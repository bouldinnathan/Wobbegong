#include "core_session.h"

#include <QByteArray>
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QProcessEnvironment>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <utility>

#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#if !defined(Q_OS_LINUX)
#error "The Qt pre-probe process boundary is Linux-only."
#endif

namespace Wobbegong {
namespace {

constexpr qint64 kMaximumHostExecutableBytes = 64 * 1024 * 1024;
constexpr int kTerminateWaitMilliseconds = 250;
constexpr int kKillWaitMilliseconds = 250;
constexpr int kFinalLeaderWaitMilliseconds = 50;
constexpr int kCancellationPollMilliseconds = 25;

class UniqueFd final {
public:
  explicit UniqueFd(const int descriptor = -1) noexcept
      : m_descriptor(descriptor) {}

  ~UniqueFd() {
    if (m_descriptor >= 0) {
      static_cast<void>(::close(m_descriptor));
    }
  }

  UniqueFd(const UniqueFd &) = delete;
  UniqueFd &operator=(const UniqueFd &) = delete;

  UniqueFd(UniqueFd &&other) noexcept
      : m_descriptor(std::exchange(other.m_descriptor, -1)) {}

  UniqueFd &operator=(UniqueFd &&other) noexcept {
    if (this != &other) {
      if (m_descriptor >= 0) {
        static_cast<void>(::close(m_descriptor));
      }
      m_descriptor = std::exchange(other.m_descriptor, -1);
    }
    return *this;
  }

  [[nodiscard]] int get() const noexcept { return m_descriptor; }

  [[nodiscard]] int release() noexcept {
    return std::exchange(m_descriptor, -1);
  }

private:
  int m_descriptor;
};

struct PinnedExecutable final {
  UniqueFd descriptor;
  QByteArray sha256;
  dev_t device = 0;
  ino_t inode = 0;
};

[[noreturn]] void invalidHost() {
  throw ClientError(
      QStringLiteral("InvalidCoreHost"),
      QStringLiteral("The core-host path must identify a stable canonical "
                     "regular executable that can be copied into a sealed "
                     "Linux execution image."),
      true);
}

[[nodiscard]] bool sameIdentity(const struct stat &left,
                                const struct stat &right) noexcept {
  return left.st_dev == right.st_dev && left.st_ino == right.st_ino &&
         left.st_mode == right.st_mode && left.st_uid == right.st_uid &&
         left.st_gid == right.st_gid && left.st_size == right.st_size &&
         left.st_mtim.tv_sec == right.st_mtim.tv_sec &&
         left.st_mtim.tv_nsec == right.st_mtim.tv_nsec &&
         left.st_ctim.tv_sec == right.st_ctim.tv_sec &&
         left.st_ctim.tv_nsec == right.st_ctim.tv_nsec;
}

void writeAll(const int descriptor, const char *data, qint64 size) {
  while (size > 0) {
    const ssize_t written =
        ::write(descriptor, data, static_cast<std::size_t>(size));
    if (written < 0 && errno == EINTR) {
      continue;
    }
    if (written <= 0) {
      invalidHost();
    }
    data += written;
    size -= written;
  }
}

[[nodiscard]] PinnedExecutable
pinExecutable(const QString &absoluteCoreHostPath) {
  const QByteArray encodedPath = QFile::encodeName(absoluteCoreHostPath);
  const QFileInfo hostInfo(absoluteCoreHostPath);
  if (absoluteCoreHostPath.isEmpty() ||
      absoluteCoreHostPath.contains(QChar::Null) || encodedPath.isEmpty() ||
      encodedPath.contains('\0') || encodedPath.size() > 4'096 ||
      !hostInfo.isAbsolute() || !hostInfo.exists() || !hostInfo.isFile() ||
      hostInfo.isSymLink() || !hostInfo.isExecutable() ||
      hostInfo.canonicalFilePath() != absoluteCoreHostPath) {
    invalidHost();
  }

  struct stat pathBefore{};
  if (::lstat(encodedPath.constData(), &pathBefore) != 0 ||
      !S_ISREG(pathBefore.st_mode) || (pathBefore.st_mode & 0111) == 0 ||
      (pathBefore.st_mode & (S_ISUID | S_ISGID)) != 0 ||
      pathBefore.st_size <= 0 ||
      pathBefore.st_size > kMaximumHostExecutableBytes) {
    invalidHost();
  }

  UniqueFd source(
      ::open(encodedPath.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  if (source.get() < 0) {
    invalidHost();
  }
  struct stat sourceBefore{};
  if (::fstat(source.get(), &sourceBefore) != 0 ||
      !sameIdentity(pathBefore, sourceBefore)) {
    invalidHost();
  }

  UniqueFd image(::memfd_create("wobbegong-core-host",
                                MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_EXEC));
  if (image.get() < 0) {
    invalidHost();
  }
  if (image.get() <= STDERR_FILENO) {
    const int replacement = ::fcntl(image.get(), F_DUPFD_CLOEXEC, 3);
    if (replacement < 0) {
      invalidHost();
    }
    image = UniqueFd(replacement);
  }

  QCryptographicHash hash(QCryptographicHash::Sha256);
  QByteArray buffer(64 * 1024, Qt::Uninitialized);
  qint64 remaining = sourceBefore.st_size;
  while (remaining > 0) {
    const auto requested =
        static_cast<std::size_t>(std::min<qint64>(remaining, buffer.size()));
    const ssize_t received = ::read(source.get(), buffer.data(), requested);
    if (received < 0 && errno == EINTR) {
      continue;
    }
    if (received <= 0) {
      invalidHost();
    }
    hash.addData(QByteArrayView(buffer.constData(), received));
    writeAll(image.get(), buffer.constData(), received);
    remaining -= received;
  }

  char excess = 0;
  ssize_t excessResult = -1;
  do {
    excessResult = ::read(source.get(), &excess, 1);
  } while (excessResult < 0 && errno == EINTR);
  if (excessResult != 0) {
    invalidHost();
  }

  struct stat sourceAfter{};
  struct stat pathAfter{};
  if (::fstat(source.get(), &sourceAfter) != 0 ||
      ::lstat(encodedPath.constData(), &pathAfter) != 0 ||
      !sameIdentity(sourceBefore, sourceAfter) ||
      !sameIdentity(sourceBefore, pathAfter)) {
    invalidHost();
  }

  if (::fchmod(image.get(), S_IRUSR | S_IXUSR) != 0) {
    invalidHost();
  }
  constexpr int requiredSeals =
      F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_EXEC;
  if (::fcntl(image.get(), F_ADD_SEALS, requiredSeals) != 0 ||
      (::fcntl(image.get(), F_GET_SEALS) & requiredSeals) != requiredSeals ||
      ::lseek(image.get(), 0, SEEK_SET) != 0) {
    invalidHost();
  }

  struct stat imageStatus{};
  if (::fstat(image.get(), &imageStatus) != 0 ||
      !S_ISREG(imageStatus.st_mode) ||
      imageStatus.st_size != sourceBefore.st_size) {
    invalidHost();
  }
  return {std::move(image), hash.result().toHex(), imageStatus.st_dev,
          imageStatus.st_ino};
}

[[nodiscard]] qint64 monotonicNanoseconds() {
  static QElapsedTimer timer = [] {
    QElapsedTimer value;
    value.start();
    return value;
  }();
  return timer.nsecsElapsed();
}

[[nodiscard]] ClientError unavailableError() {
  return ClientError(QStringLiteral("CoreUnavailable"),
                     QStringLiteral("The local synthetic core host stopped."),
                     true);
}

[[nodiscard]] bool processGroupExists(const qint64 processGroupId) noexcept {
  if (processGroupId <= 1 ||
      processGroupId > std::numeric_limits<pid_t>::max()) {
    return false;
  }
  errno = 0;
  const int result = ::kill(-static_cast<pid_t>(processGroupId), 0);
  return result == 0 || errno == EPERM;
}

} // namespace

CoreSession::CoreSession(
    const QString &absoluteCoreHostPath, const int callTimeoutMilliseconds,
    std::shared_ptr<std::atomic_bool> cancellationRequested)
    : m_unreadCounts(roomUnreadCounts()),
      m_callTimeoutMilliseconds(callTimeoutMilliseconds),
      m_cancellationRequested(std::move(cancellationRequested)) {
  if (m_cancellationRequested == nullptr) {
    m_cancellationRequested = std::make_shared<std::atomic_bool>(false);
  }
  if (callTimeoutMilliseconds < kMinimumCoreCallTimeoutMilliseconds ||
      callTimeoutMilliseconds > kMaximumCoreCallTimeoutMilliseconds) {
    throw ClientError(QStringLiteral("InvalidTimeout"),
                      QStringLiteral("The core-call timeout is invalid."),
                      true);
  }
  checkCancellation();

  PinnedExecutable pinned = pinExecutable(absoluteCoreHostPath);
  m_hostImageSha256 = pinned.sha256;
  const int executableDescriptor = pinned.descriptor.get();
  m_process = std::make_unique<QProcess>();

  QProcessEnvironment environment;
  environment.insert(QStringLiteral("LANG"), QStringLiteral("C.UTF-8"));
  environment.insert(QStringLiteral("LC_ALL"), QStringLiteral("C.UTF-8"));
  m_process->setProcessEnvironment(environment);
  m_process->setWorkingDirectory(QStringLiteral("/"));
  m_process->setProgram(QStringLiteral("/proc/self/fd/2"));
  m_process->setArguments({QStringLiteral("--stdio-protocol-v3")});
  m_process->setProcessChannelMode(QProcess::SeparateChannels);
  m_process->setInputChannelMode(QProcess::ManagedInputChannel);
  QProcess *const childProcess = m_process.get();
  m_process->setChildProcessModifier([childProcess, executableDescriptor] {
    if (::dup2(executableDescriptor, STDERR_FILENO) != STDERR_FILENO) {
      childProcess->failChildProcessModifier("pin executable descriptor",
                                             errno);
    }
  });

  const QProcess::UnixProcessFlags childFlags =
      QProcess::UnixProcessFlag::ResetSignalHandlers |
      QProcess::UnixProcessFlag::CloseFileDescriptors |
      QProcess::UnixProcessFlag::CreateNewSession |
      QProcess::UnixProcessFlag::DisconnectControllingTerminal |
      QProcess::UnixProcessFlag::ResetIds |
      QProcess::UnixProcessFlag::DisableCoreDumps;
  m_process->setUnixProcessParameters(childFlags);
  if (m_process->unixProcessParameters().flags != childFlags) {
    m_closed = true;
    throw ClientError(
        QStringLiteral("CoreUnavailable"),
        QStringLiteral("The local synthetic core host could not start."), true);
  }

  m_process->start(QIODevice::ReadWrite | QIODevice::Unbuffered);
  if (!m_process->waitForStarted(m_callTimeoutMilliseconds)) {
    m_closed = true;
    if (m_process->state() != QProcess::NotRunning) {
      m_process->kill();
      static_cast<void>(
          m_process->waitForFinished(kFinalLeaderWaitMilliseconds));
    }
    if (m_process->state() != QProcess::NotRunning) {
      m_process->blockSignals(true);
      m_process->disconnect();
      static_cast<void>(m_process.release());
    }
    throw ClientError(
        QStringLiteral("CoreUnavailable"),
        QStringLiteral("The local synthetic core host could not start."), true);
  }
  m_process->setChildProcessModifier({});

  m_processId = m_process->processId();
  if (m_processId <= 1 || m_processId > std::numeric_limits<pid_t>::max()) {
    close();
    throw ClientError(
        QStringLiteral("CoreUnavailable"),
        QStringLiteral("The local synthetic core host could not start."), true);
  }
  const auto childPid = static_cast<pid_t>(m_processId);
  // Record the expected diagnostic before observations that can race a
  // hostile leader exiting. This numeric PGID is never used as a signal target.
  m_processGroupId = m_processId;
  const pid_t observedSession = ::getsid(childPid);
  const pid_t observedGroup = ::getpgid(childPid);
  if (observedSession != childPid || observedGroup != childPid ||
      observedGroup == ::getpgrp()) {
    close();
    throw ClientError(
        QStringLiteral("CoreUnavailable"),
        QStringLiteral("The local synthetic core host could not start."), true);
  }
  const QByteArray executableLink = QByteArrayLiteral("/proc/") +
                                    QByteArray::number(m_processId) +
                                    QByteArrayLiteral("/exe");
  struct stat executedImage{};
  if (::stat(executableLink.constData(), &executedImage) != 0 ||
      executedImage.st_dev != pinned.device ||
      executedImage.st_ino != pinned.inode || m_hostImageSha256.size() != 64) {
    close();
    throw ClientError(
        QStringLiteral("CoreUnavailable"),
        QStringLiteral("The local synthetic core host could not start."), true);
  }
  checkCancellation();
}

CoreSession::~CoreSession() { close(); }

ServiceStatus CoreSession::serviceStatus() {
  try {
    return decodeStatusResult(call(QStringLiteral("get_status")));
  } catch (const ClientError &error) {
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

Snapshot CoreSession::createProfile() {
  Snapshot snapshot =
      snapshotCall(QStringLiteral("create_profile"), QStringLiteral("locked"),
                   QStringLiteral("pending"));
  m_profileUnlocked = false;
  return snapshot;
}

Snapshot CoreSession::approveSecondDevice() {
  Snapshot snapshot =
      snapshotCall(QStringLiteral("approve_second_device"),
                   QStringLiteral("locked"), QStringLiteral("approved"));
  m_profileUnlocked = false;
  return snapshot;
}

Snapshot CoreSession::unlockProfile() {
  Snapshot snapshot =
      snapshotCall(QStringLiteral("unlock_profile"), QStringLiteral("unlocked"),
                   QStringLiteral("approved"));
  m_profileUnlocked = true;
  m_selectedRoomSelector.clear();
  m_hasCurrentAttachment = false;
  m_currentAttachment = {};
  m_currentAttachmentCompletion.clear();
  return snapshot;
}

Snapshot CoreSession::lockProfile() {
  Snapshot snapshot =
      snapshotCall(QStringLiteral("lock_profile"), QStringLiteral("locked"),
                   QStringLiteral("approved"));
  m_profileUnlocked = false;
  m_attachmentCapacityExhausted = false;
  m_selectedRoomSelector.clear();
  m_hasCurrentAttachment = false;
  m_currentAttachment = {};
  m_currentAttachmentCompletion.clear();
  return snapshot;
}

SelectedRoomView CoreSession::selectRoom(const QString &selector) {
  try {
    const qsizetype index = roomSelectors().indexOf(selector);
    if (index < 0 || index >= m_unreadCounts.size()) {
      terminalFailure(
          QStringLiteral("ProtocolViolation"),
          QStringLiteral("The shell request was not representable."));
    }
    SelectedRoomView selected =
        decodeSelectedRoomResult(call(QStringLiteral("select_room"), selector),
                                 selector, m_unreadCounts.at(index));
    if (!m_profileUnlocked) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    m_selectedRoomSelector = selector;
    m_hasCurrentAttachment = false;
    m_currentAttachment = {};
    m_currentAttachmentCompletion.clear();
    return selected;
  } catch (const ClientError &error) {
    if (error.code() == QStringLiteral("ProfileLocked") && m_profileUnlocked) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

TimelinePageView CoreSession::timelinePage(const std::uint64_t start,
                                           const std::uint64_t count) {
  try {
    const JsonValue result =
        call(QStringLiteral("timeline_page"), {}, start, count);
    if (!m_profileUnlocked || m_selectedRoomSelector.isEmpty()) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    return decodeTimelinePageResult(result, start, count);
  } catch (const ClientError &error) {
    const bool stateDrift =
        (error.code() == QStringLiteral("RoomSelectionRequired") &&
         (!m_profileUnlocked || !m_selectedRoomSelector.isEmpty())) ||
        (error.code() == QStringLiteral("ProfileLocked") && m_profileUnlocked);
    if (stateDrift) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

SearchView CoreSession::searchRoom(const QString &term,
                                   const std::uint64_t maximumResults) {
  try {
    const JsonValue result =
        call(QStringLiteral("search_room"), term, maximumResults);
    if (!m_profileUnlocked || m_selectedRoomSelector.isEmpty()) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    return decodeSearchResult(result, term, maximumResults);
  } catch (const ClientError &error) {
    const bool stateDrift =
        (error.code() == QStringLiteral("RoomSelectionRequired") &&
         (!m_profileUnlocked || !m_selectedRoomSelector.isEmpty())) ||
        (error.code() == QStringLiteral("ProfileLocked") && m_profileUnlocked);
    if (stateDrift) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

UnreadView CoreSession::markRoomRead() {
  try {
    const JsonValue result = call(QStringLiteral("mark_room_read"));
    const qsizetype index = roomSelectors().indexOf(m_selectedRoomSelector);
    if (!m_profileUnlocked || index < 0 || index >= m_unreadCounts.size()) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    QVector<std::uint64_t> expected = m_unreadCounts;
    expected[index] = 0;
    UnreadView unread = decodeUnreadResult(result, expected);
    m_unreadCounts = std::move(expected);
    return unread;
  } catch (const ClientError &error) {
    const bool stateDrift =
        (error.code() == QStringLiteral("RoomSelectionRequired") &&
         (!m_profileUnlocked || !m_selectedRoomSelector.isEmpty())) ||
        (error.code() == QStringLiteral("ProfileLocked") && m_profileUnlocked);
    if (stateDrift) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

ComposerViewV3
CoreSession::composerPreview(const QString &templateSelector,
                             const QVector<QString> &attachmentKinds) {
  try {
    const JsonValue result = call(QStringLiteral("composer_preview"),
                                  templateSelector, 0, 0, {}, attachmentKinds);
    if (!m_profileUnlocked || m_selectedRoomSelector.isEmpty()) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    return decodeV3ComposerResult(result, m_selectedRoomSelector,
                                  templateSelector, attachmentKinds);
  } catch (const ClientError &error) {
    const bool stateDrift =
        (error.code() == QStringLiteral("RoomSelectionRequired") &&
         (!m_profileUnlocked || !m_selectedRoomSelector.isEmpty())) ||
        (error.code() == QStringLiteral("ProfileLocked") && m_profileUnlocked);
    if (stateDrift) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

AttachmentViewV3 CoreSession::startAttachment(const QString &attachmentKind,
                                              const QString &completion) {
  const bool pendingBefore =
      m_hasCurrentAttachment && m_currentAttachment.state.pending();
  const bool capacityExhaustedBefore = m_attachmentCapacityExhausted;
  try {
    const JsonValue result = call(QStringLiteral("start_attachment"),
                                  attachmentKind, 0, 0, completion);
    if (!m_profileUnlocked || m_selectedRoomSelector.isEmpty() ||
        pendingBefore || capacityExhaustedBefore) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    AttachmentViewV3 attachment =
        decodeV3AttachmentResult(result, attachmentKind);
    if (attachment.state.kind != AttachmentStateKindV3::Queued) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    m_currentAttachment = attachment;
    m_currentAttachmentCompletion = completion;
    m_hasCurrentAttachment = true;
    return attachment;
  } catch (const ClientError &error) {
    const bool selectionDrift =
        (error.code() == QStringLiteral("RoomSelectionRequired") &&
         (!m_profileUnlocked || !m_selectedRoomSelector.isEmpty())) ||
        (error.code() == QStringLiteral("ProfileLocked") &&
         m_profileUnlocked) ||
        ((error.code() == QStringLiteral("AttachmentRequestPending") ||
          error.code() == QStringLiteral("CapacityExceeded")) &&
         (!m_profileUnlocked || m_selectedRoomSelector.isEmpty()));
    const bool pendingDrift =
        error.code() == QStringLiteral("AttachmentRequestPending") &&
        !pendingBefore;
    const bool capacityDrift =
        error.code() == QStringLiteral("CapacityExceeded") && pendingBefore;
    if (selectionDrift || pendingDrift || capacityDrift) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.code() == QStringLiteral("CapacityExceeded")) {
      m_attachmentCapacityExhausted = true;
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

AttachmentViewV3 CoreSession::getAttachment() {
  const bool presentBefore = m_hasCurrentAttachment;
  try {
    const JsonValue result = call(QStringLiteral("get_attachment"));
    if (!m_profileUnlocked || m_selectedRoomSelector.isEmpty() ||
        !presentBefore) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    AttachmentViewV3 attachment =
        decodeV3AttachmentResult(result, m_currentAttachment.kind);
    if (!(attachment == m_currentAttachment)) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    return attachment;
  } catch (const ClientError &error) {
    const bool selectionDrift =
        (error.code() == QStringLiteral("RoomSelectionRequired") &&
         (!m_profileUnlocked || !m_selectedRoomSelector.isEmpty())) ||
        (error.code() == QStringLiteral("ProfileLocked") &&
         m_profileUnlocked) ||
        (error.code() == QStringLiteral("AttachmentRequestRequired") &&
         (!m_profileUnlocked || m_selectedRoomSelector.isEmpty()));
    if (selectionDrift ||
        (error.code() == QStringLiteral("AttachmentRequestRequired") &&
         presentBefore)) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

AttachmentViewV3 CoreSession::advanceAttachment() {
  const bool presentBefore = m_hasCurrentAttachment;
  const bool pendingBefore =
      presentBefore && m_currentAttachment.state.pending();
  try {
    const JsonValue result = call(QStringLiteral("advance_attachment"));
    if (!m_profileUnlocked || m_selectedRoomSelector.isEmpty() ||
        !pendingBefore) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    AttachmentViewV3 attachment =
        decodeV3AttachmentResult(result, m_currentAttachment.kind);
    AttachmentStateV3 expected;
    if (m_currentAttachment.state.kind == AttachmentStateKindV3::Queued) {
      expected.kind = AttachmentStateKindV3::InProgress;
      expected.progressBasisPoints = 2'500;
    } else if (m_currentAttachment.state.kind ==
               AttachmentStateKindV3::InProgress) {
      const std::uint64_t previous =
          m_currentAttachment.state.progressBasisPoints;
      if (previous < 7'500) {
        expected.kind = AttachmentStateKindV3::InProgress;
        expected.progressBasisPoints = previous + 2'500;
      } else if (previous == 7'500 &&
                 m_currentAttachmentCompletion == QStringLiteral("succeed")) {
        expected.kind = AttachmentStateKindV3::Ready;
        expected.progressBasisPoints = 10'000;
      } else if (previous == 7'500 && m_currentAttachmentCompletion ==
                                          QStringLiteral("retryable-failure")) {
        expected.kind = AttachmentStateKindV3::Failed;
        expected.failureCode = QStringLiteral("synthetic-transient");
        expected.retryable = true;
      } else {
        terminalFailure(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."));
      }
    } else {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    if (!(attachment.state == expected)) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    m_currentAttachment = attachment;
    return attachment;
  } catch (const ClientError &error) {
    const bool selectionDrift =
        (error.code() == QStringLiteral("RoomSelectionRequired") &&
         (!m_profileUnlocked || !m_selectedRoomSelector.isEmpty())) ||
        (error.code() == QStringLiteral("ProfileLocked") &&
         m_profileUnlocked) ||
        (error.code() == QStringLiteral("AttachmentRequestRequired") &&
         (!m_profileUnlocked || m_selectedRoomSelector.isEmpty()));
    const bool requiredDrift =
        error.code() == QStringLiteral("AttachmentRequestRequired") &&
        presentBefore;
    const bool terminalDrift =
        error.code() == QStringLiteral("DuplicateTerminalResult") &&
        (!presentBefore || pendingBefore);
    if (selectionDrift || requiredDrift || terminalDrift) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

AttachmentViewV3 CoreSession::cancelAttachment() {
  const bool presentBefore = m_hasCurrentAttachment;
  const bool pendingBefore =
      presentBefore && m_currentAttachment.state.pending();
  try {
    const JsonValue result = call(QStringLiteral("cancel_attachment"));
    if (!m_profileUnlocked || m_selectedRoomSelector.isEmpty() ||
        !pendingBefore) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    AttachmentViewV3 attachment =
        decodeV3AttachmentResult(result, m_currentAttachment.kind);
    AttachmentStateV3 expected;
    expected.kind = AttachmentStateKindV3::Cancelled;
    expected.reason = QStringLiteral("user");
    if (!(attachment.state == expected)) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    m_currentAttachment = attachment;
    return attachment;
  } catch (const ClientError &error) {
    const bool selectionDrift =
        (error.code() == QStringLiteral("RoomSelectionRequired") &&
         (!m_profileUnlocked || !m_selectedRoomSelector.isEmpty())) ||
        (error.code() == QStringLiteral("ProfileLocked") &&
         m_profileUnlocked) ||
        (error.code() == QStringLiteral("AttachmentRequestRequired") &&
         (!m_profileUnlocked || m_selectedRoomSelector.isEmpty()));
    const bool requiredDrift =
        error.code() == QStringLiteral("AttachmentRequestRequired") &&
        presentBefore;
    const bool terminalDrift =
        error.code() == QStringLiteral("DuplicateTerminalResult") &&
        (!presentBefore || pendingBefore);
    if (selectionDrift || requiredDrift || terminalDrift) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

AttachmentViewV3 CoreSession::retryAttachment() {
  const bool presentBefore = m_hasCurrentAttachment;
  const bool retryableBefore =
      presentBefore &&
      m_currentAttachment.state.kind == AttachmentStateKindV3::Failed &&
      m_currentAttachment.state.retryable;
  const bool capacityExhaustedBefore = m_attachmentCapacityExhausted;
  try {
    const JsonValue result = call(QStringLiteral("retry_attachment"));
    if (!m_profileUnlocked || m_selectedRoomSelector.isEmpty() ||
        !retryableBefore || capacityExhaustedBefore) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    AttachmentViewV3 attachment =
        decodeV3AttachmentResult(result, m_currentAttachment.kind);
    if (attachment.state.kind != AttachmentStateKindV3::Queued) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    m_currentAttachment = attachment;
    m_currentAttachmentCompletion = QStringLiteral("succeed");
    return attachment;
  } catch (const ClientError &error) {
    const bool selectionDrift =
        (error.code() == QStringLiteral("RoomSelectionRequired") &&
         (!m_profileUnlocked || !m_selectedRoomSelector.isEmpty())) ||
        (error.code() == QStringLiteral("ProfileLocked") &&
         m_profileUnlocked) ||
        (error.code() == QStringLiteral("AttachmentRequestRequired") &&
         (!m_profileUnlocked || m_selectedRoomSelector.isEmpty()));
    const bool requiredDrift =
        error.code() == QStringLiteral("AttachmentRequestRequired") &&
        presentBefore;
    const bool retryDrift =
        error.code() == QStringLiteral("RequestNotRetryable") &&
        (!presentBefore || retryableBefore || capacityExhaustedBefore);
    const bool capacityDrift =
        error.code() == QStringLiteral("CapacityExceeded") &&
        (!m_profileUnlocked || m_selectedRoomSelector.isEmpty() ||
         !presentBefore);
    if (selectionDrift || requiredDrift || retryDrift || capacityDrift) {
      close();
      throw ClientError(QStringLiteral("ProtocolViolation"),
                        QStringLiteral("The core response was malformed."),
                        true);
    }
    if (error.code() == QStringLiteral("CapacityExceeded")) {
      m_attachmentCapacityExhausted = true;
    }
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

void CoreSession::verifyContributionDisabled(const QString &resource) {
  try {
    static_cast<void>(
        call(QStringLiteral("verify_contribution_disabled"), resource));
  } catch (const ClientError &error) {
    if (error.code() == QStringLiteral("MoratoriumActive")) {
      throw;
    }
    close();
    throw ClientError(
        QStringLiteral("ProtocolViolation"),
        QStringLiteral(
            "The core host violated the mandatory contribution moratoria."),
        true);
  }
  close();
  throw ClientError(
      QStringLiteral("ProtocolViolation"),
      QStringLiteral(
          "The core host violated the mandatory contribution moratoria."),
      true);
}

void CoreSession::close() noexcept {
  if (m_closed) {
    return;
  }
  m_closed = true;
  if (m_process != nullptr) {
    m_process->closeWriteChannel();
  }

  if (m_process != nullptr && m_process->state() != QProcess::NotRunning) {
    m_process->terminate();
    static_cast<void>(m_process->waitForFinished(kTerminateWaitMilliseconds));
  }
  if (m_process != nullptr && m_process->state() != QProcess::NotRunning) {
    m_process->kill();
    static_cast<void>(m_process->waitForFinished(kKillWaitMilliseconds));
  }
  if (m_process != nullptr && m_process->state() != QProcess::NotRunning) {
    m_process->blockSignals(true);
    m_process->disconnect();
    static_cast<void>(m_process.release());
  }
}

void CoreSession::requestCancellation() noexcept {
  m_cancellationRequested->store(true, std::memory_order_release);
}

bool CoreSession::closed() const noexcept { return m_closed; }

QByteArray CoreSession::hostImageSha256() const { return m_hostImageSha256; }

qint64 CoreSession::processGroupId() const noexcept { return m_processGroupId; }

bool CoreSession::processGroupAlive() const noexcept {
  return processGroupExists(m_processGroupId);
}

JsonValue CoreSession::call(const QString &operation,
                            const QString &stringArgument,
                            const std::uint64_t firstInteger,
                            const std::uint64_t secondInteger,
                            const QString &secondStringArgument,
                            const QVector<QString> &stringListArgument) {
  if (m_closed || m_process == nullptr) {
    throw ClientError(QStringLiteral("SessionClosed"),
                      QStringLiteral("The local core session is closed."),
                      true);
  }
  if (m_busy) {
    throw ClientError(QStringLiteral("SessionBusy"),
                      QStringLiteral("A local core call is already active."),
                      false);
  }
  if (m_requestId >= kMaximumRequestId) {
    close();
    throw ClientError(
        QStringLiteral("RequestIdExhausted"),
        QStringLiteral("The local core session must be restarted."), true);
  }
  if (m_process->bytesAvailable() > 0 || m_process->waitForReadyRead(0)) {
    terminalFailure(QStringLiteral("ProtocolViolation"),
                    QStringLiteral("The core response was malformed."));
  }
  checkCancellation();

  m_busy = true;
  struct BusyReset final {
    bool &busy;
    ~BusyReset() { busy = false; }
  } reset{m_busy};

  const std::uint64_t requestId = ++m_requestId;
  m_deadlineNanoseconds =
      monotonicNanoseconds() +
      static_cast<qint64>(m_callTimeoutMilliseconds) * 1'000'000;
  try {
    QByteArray request;
    if (operation == QStringLiteral("select_room")) {
      request = encodeV3SelectRoomRequest(requestId, stringArgument);
    } else if (operation == QStringLiteral("timeline_page")) {
      request =
          encodeV3TimelinePageRequest(requestId, firstInteger, secondInteger);
    } else if (operation == QStringLiteral("search_room")) {
      request =
          encodeV3SearchRoomRequest(requestId, stringArgument, firstInteger);
    } else if (operation == QStringLiteral("composer_preview")) {
      request = encodeV3ComposerPreviewRequest(requestId, stringArgument,
                                               stringListArgument);
    } else if (operation == QStringLiteral("start_attachment")) {
      request = encodeV3StartAttachmentRequest(requestId, stringArgument,
                                               secondStringArgument);
    } else {
      if (firstInteger != 0 || secondInteger != 0 ||
          !secondStringArgument.isEmpty() || !stringListArgument.isEmpty()) {
        terminalFailure(
            QStringLiteral("ProtocolViolation"),
            QStringLiteral("The shell request was not representable."));
      }
      request = encodeV3Request(requestId, operation, stringArgument);
    }
    writeFrame(request);
    QByteArray response = readFrame();
    checkCancellation();
    return decodeV3Response(response, requestId, operation).result;
  } catch (const ClientError &error) {
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

Snapshot CoreSession::snapshotCall(const QString &operation,
                                   const QString &expectedLockState,
                                   const QString &expectedApproval) {
  try {
    Snapshot snapshot =
        decodeSnapshotResult(call(operation), operation, m_unreadCounts);
    if (snapshot.profile.lockState != expectedLockState ||
        snapshot.profile.approval != expectedApproval) {
      terminalFailure(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."));
    }
    return snapshot;
  } catch (const ClientError &error) {
    if (error.terminal()) {
      close();
    }
    throw;
  }
}

void CoreSession::writeFrame(const QByteArray &payload) {
  if (payload.isEmpty() || payload.size() > kMaximumFrameBytes) {
    terminalFailure(
        QStringLiteral("ProtocolViolation"),
        QStringLiteral("The shell request exceeded its fixed bound."));
  }
  const auto length = static_cast<std::uint32_t>(payload.size());
  QByteArray frame(4, '\0');
  frame[0] = static_cast<char>((length >> 24U) & 0xffU);
  frame[1] = static_cast<char>((length >> 16U) & 0xffU);
  frame[2] = static_cast<char>((length >> 8U) & 0xffU);
  frame[3] = static_cast<char>(length & 0xffU);
  frame.append(payload);

  const qint64 accepted = m_process->write(frame);
  if (accepted != frame.size()) {
    terminalFailure(QStringLiteral("CoreUnavailable"),
                    QStringLiteral("The local synthetic core host stopped."));
  }
  while (m_process->bytesToWrite() > 0) {
    checkCancellation();
    const int remaining = remainingMilliseconds();
    if (remaining <= 0) {
      terminalFailure(QStringLiteral("CoreTimeout"),
                      QStringLiteral("The local core call timed out."));
    }
    const int slice = std::min(remaining, kCancellationPollMilliseconds);
    if (!m_process->waitForBytesWritten(slice)) {
      checkCancellation();
      if (remainingMilliseconds() <= 0) {
        terminalFailure(QStringLiteral("CoreTimeout"),
                        QStringLiteral("The local core call timed out."));
      }
      if (m_process->state() == QProcess::NotRunning) {
        throw unavailableError();
      }
    }
  }
}

QByteArray CoreSession::readFrame() {
  const QByteArray header = readExact(4);
  const auto byte = [&header](const qsizetype index) {
    return static_cast<std::uint32_t>(
        static_cast<unsigned char>(header.at(index)));
  };
  const std::uint32_t length =
      (byte(0) << 24U) | (byte(1) << 16U) | (byte(2) << 8U) | byte(3);
  if (length == 0 || length > static_cast<std::uint32_t>(kMaximumFrameBytes)) {
    terminalFailure(QStringLiteral("ProtocolViolation"),
                    QStringLiteral("The core response was malformed."));
  }
  QByteArray payload = readExact(static_cast<qsizetype>(length));
  checkCancellation();
  if (m_process->bytesAvailable() > 0 || m_process->waitForReadyRead(0)) {
    terminalFailure(QStringLiteral("ProtocolViolation"),
                    QStringLiteral("The core response was malformed."));
  }
  return payload;
}

QByteArray CoreSession::readExact(const qsizetype size) {
  QByteArray result;
  result.reserve(size);
  while (result.size() < size) {
    checkCancellation();
    const qint64 wanted = size - result.size();
    const QByteArray chunk = m_process->read(wanted);
    if (!chunk.isEmpty()) {
      result.append(chunk);
      continue;
    }
    const int remaining = remainingMilliseconds();
    if (remaining <= 0) {
      terminalFailure(QStringLiteral("CoreTimeout"),
                      QStringLiteral("The local core call timed out."));
    }
    const int slice = std::min(remaining, kCancellationPollMilliseconds);
    if (!m_process->waitForReadyRead(slice)) {
      checkCancellation();
      if (remainingMilliseconds() <= 0) {
        terminalFailure(QStringLiteral("CoreTimeout"),
                        QStringLiteral("The local core call timed out."));
      }
      if (m_process->state() == QProcess::NotRunning) {
        throw unavailableError();
      }
    }
  }
  return result;
}

int CoreSession::remainingMilliseconds() const {
  const qint64 remainingNanoseconds =
      m_deadlineNanoseconds - monotonicNanoseconds();
  if (remainingNanoseconds <= 0) {
    return 0;
  }
  const qint64 roundedUp = (remainingNanoseconds + 999'999) / 1'000'000;
  return static_cast<int>(
      std::min<qint64>(roundedUp, std::numeric_limits<int>::max()));
}

void CoreSession::checkCancellation() {
  if (m_cancellationRequested->load(std::memory_order_acquire)) {
    terminalFailure(
        QStringLiteral("CoreCancelled"),
        QStringLiteral(
            "The pending local core call was cancelled; the session closed."));
  }
}

[[noreturn]] void CoreSession::terminalFailure(const QString &code,
                                               const QString &message) {
  close();
  throw ClientError(code, message, true);
}

} // namespace Wobbegong
