#include "controller.h"

#include <QMetaObject>
#include <QPointer>
#include <QThread>
#include <QVariantMap>

#include <algorithm>
#include <limits>
#include <utility>

namespace Wobbegong {
namespace {

[[nodiscard]] int validatedCallTimeout(const int callTimeoutMilliseconds) {
  if (callTimeoutMilliseconds < kMinimumCoreCallTimeoutMilliseconds ||
      callTimeoutMilliseconds > kMaximumCoreCallTimeoutMilliseconds) {
    throw ClientError(QStringLiteral("InvalidTimeout"),
                      QStringLiteral("The core-call timeout is invalid."),
                      true);
  }
  return callTimeoutMilliseconds;
}

[[nodiscard]] int
shutdownWaitForValidatedTimeout(const int callTimeoutMilliseconds) noexcept {
  const std::int64_t widened =
      static_cast<std::int64_t>(callTimeoutMilliseconds) + 1'000;
  return static_cast<int>(std::clamp<std::int64_t>(widened, 1'500, 31'000));
}

} // namespace

class CoreWorkerContext final : public QObject {
public:
  CoreWorkerContext(QString absoluteCoreHostPath,
                    const int callTimeoutMilliseconds,
                    std::shared_ptr<std::atomic_bool> cancellationRequested)
      : m_absoluteCoreHostPath(std::move(absoluteCoreHostPath)),
        m_callTimeoutMilliseconds(callTimeoutMilliseconds),
        m_cancellationRequested(std::move(cancellationRequested)) {}

  CoreSession &session() {
    if (m_session == nullptr) {
      m_session = std::make_unique<CoreSession>(m_absoluteCoreHostPath,
                                                m_callTimeoutMilliseconds,
                                                m_cancellationRequested);
    }
    return *m_session;
  }

  void close() noexcept {
    if (m_session != nullptr) {
      m_session->close();
    }
  }

private:
  QString m_absoluteCoreHostPath;
  int m_callTimeoutMilliseconds = 3'000;
  std::shared_ptr<std::atomic_bool> m_cancellationRequested;
  std::unique_ptr<CoreSession> m_session;
};

Controller::Controller(const QString &absoluteCoreHostPath,
                       const int callTimeoutMilliseconds, QObject *parent)
    : QObject(parent),
      m_callTimeoutMilliseconds(validatedCallTimeout(callTimeoutMilliseconds)),
      m_shutdownWaitMilliseconds(
          shutdownWaitForValidatedTimeout(m_callTimeoutMilliseconds)),
      m_cancellationRequested(std::make_shared<std::atomic_bool>(false)),
      m_workerThread(new QThread),
      m_workerContext(new CoreWorkerContext(absoluteCoreHostPath,
                                            m_callTimeoutMilliseconds,
                                            m_cancellationRequested)) {
  m_workerThread->setObjectName(QStringLiteral("wobbegong-core-worker"));
  m_workerContext->moveToThread(m_workerThread);
  QObject::connect(m_workerThread, &QThread::finished, m_workerContext,
                   &QObject::deleteLater);
  m_workerThread->start();
}

Controller::~Controller() {
  m_shuttingDown = true;
  m_cancellationRequested->store(true, std::memory_order_release);
  if (m_workerThread == nullptr) {
    return;
  }

  m_workerThread->quit();
  if (!m_workerThread->wait(
          static_cast<unsigned long>(m_shutdownWaitMilliseconds))) {
    // CoreSession's polled cancellation and bounded exact-leader teardown
    // should make this unreachable. Do not destroy a running QThread or touch
    // its thread-affine QProcess if the host violates those bounds.
    m_workerThread->setParent(nullptr);
    m_workerThread = nullptr;
    m_workerContext = nullptr;
    return;
  }
  delete m_workerThread;
  m_workerThread = nullptr;
  m_workerContext = nullptr;
}

QString Controller::notice() const { return m_notice; }

QString Controller::lockState() const { return m_lockState; }

QString Controller::approvalState() const { return m_approvalState; }

QString Controller::recoveryWarningText() const { return m_recoveryWarning; }

QString Controller::communityTitleText() const { return m_communityTitle; }

QString Controller::selectedRoomTitle() const { return m_selectedRoomTitle; }

QString Controller::selectedRoomSelector() const {
  return m_selectedRoomSelector;
}

qulonglong Controller::selectedRoomUnreadCount() const noexcept {
  return m_selectedRoomUnreadCount;
}

QVariantList Controller::rooms() const { return m_rooms; }

QVariantList Controller::timeline() const { return m_timeline; }

QVariantList Controller::searchResults() const { return m_searchResults; }

QString Controller::composerTemplate() const { return m_composerTemplate; }

QVariantList Controller::composerAttachments() const {
  return m_composerAttachments;
}

bool Controller::attachmentPresent() const noexcept {
  return !m_attachmentKind.isEmpty();
}

QString Controller::attachmentKind() const { return m_attachmentKind; }

QString Controller::attachmentDisplayName() const {
  return m_attachmentDisplayName;
}

QString Controller::attachmentMediaType() const {
  return m_attachmentMediaType;
}

qulonglong Controller::attachmentDeclaredSizeBytes() const noexcept {
  return m_attachmentDeclaredSizeBytes;
}

QString Controller::attachmentStatus() const { return m_attachmentStatus; }

qulonglong Controller::attachmentProgressBasisPoints() const noexcept {
  return m_attachmentProgressBasisPoints;
}

QString Controller::attachmentFailureCode() const {
  return m_attachmentFailureCode;
}

bool Controller::attachmentPending() const noexcept {
  return m_attachmentStatus == QStringLiteral("queued") ||
         m_attachmentStatus == QStringLiteral("in-progress");
}

bool Controller::attachmentRetryable() const noexcept {
  return m_attachmentRetryable;
}

QVariantList Controller::contributions() const { return m_contributions; }

bool Controller::roomSelected() const noexcept {
  return !m_selectedRoomSelector.isEmpty();
}

bool Controller::pageHasMore() const noexcept { return m_pageHasMore; }

qulonglong Controller::pageStart() const noexcept { return m_pageStart; }

qulonglong Controller::nextPageStart() const noexcept {
  return m_nextPageStart;
}

bool Controller::locked() const noexcept {
  return m_lockState != QStringLiteral("unlocked");
}

bool Controller::sessionAvailable() const noexcept {
  return m_sessionAvailable;
}

bool Controller::busy() const noexcept { return m_busy; }

#if defined(WOBBEGONG_QT_ASYNC_TESTING)
qulonglong Controller::closeRequestCountForTesting() const noexcept {
  return m_workerCloseRequestCount;
}
#endif

void Controller::initializeStatus() { dispatch(Action::InitializeStatus); }

void Controller::createProfile() { dispatch(Action::CreateProfile); }

void Controller::approveSecondDevice() {
  dispatch(Action::ApproveSecondDevice);
}

void Controller::unlockProfile() { dispatch(Action::UnlockProfile); }

void Controller::lockProfile() {
  if (m_busy) {
    cancelPendingAndRedact();
    return;
  }
  redactForLockAttempt();
  dispatch(Action::LockProfile);
}

void Controller::selectRoom(const QString &selector) {
  dispatch(Action::SelectRoom, selector);
}

void Controller::loadFirstPage() { dispatch(Action::TimelinePage, {}, 0); }

void Controller::loadNextPage() {
  if (!roomSelected() || !m_pageHasMore) {
    m_notice = QStringLiteral("No next bounded synthetic page is available.");
    emit stateChanged();
    return;
  }
  dispatch(Action::TimelinePage, {}, m_nextPageStart);
}

void Controller::searchRoom(const QString &term) {
  dispatch(Action::SearchRoom, term);
}

void Controller::markRoomRead() { dispatch(Action::MarkRoomRead); }

void Controller::previewFixedComposer() {
  dispatch(Action::ComposerPreview, QStringLiteral("accessibility-check"));
}

void Controller::previewRetryPathComposer() {
  dispatch(Action::ComposerPreview, QStringLiteral("retry-path-check"));
}

void Controller::previewEmptyStatusComposer() {
  dispatch(Action::ComposerPreview, QStringLiteral("status-check"));
}

void Controller::startSuccessfulImageAttachment() {
  dispatch(Action::StartAttachment, QStringLiteral("synthetic-image-metadata"),
           0, QStringLiteral("succeed"));
}

void Controller::startRetryableDocumentAttachment() {
  dispatch(Action::StartAttachment,
           QStringLiteral("synthetic-document-metadata"), 0,
           QStringLiteral("retryable-failure"));
}

void Controller::refreshAttachment() { dispatch(Action::GetAttachment); }

void Controller::advanceAttachment() { dispatch(Action::AdvanceAttachment); }

void Controller::cancelAttachmentRequest() {
  dispatch(Action::CancelAttachment);
}

void Controller::retryAttachment() { dispatch(Action::RetryAttachment); }

void Controller::verifyContributionDisabled(const QString &resource) {
  dispatch(Action::VerifyContributionDisabled, resource);
}

void Controller::cancelPending() {
  if (!m_busy) {
    m_notice = QStringLiteral("No local core call is pending.");
    emit stateChanged();
    return;
  }
  cancelPendingAndRedact();
}

void Controller::dispatch(const Action action, const QString &stringArgument,
                          const std::uint64_t integerArgument,
                          const QString &secondStringArgument) {
  if (m_shuttingDown) {
    return;
  }
  if (m_busy) {
    m_notice = QStringLiteral(
        "A local core call is already active; no action was queued.");
    emit stateChanged();
    return;
  }
  if (!m_sessionAvailable || m_workerContext == nullptr) {
    m_notice = QStringLiteral("The local core session is closed.");
    m_lockState = QStringLiteral("locked");
    clearProjectedContent();
    emit stateChanged();
    return;
  }
  if (m_nextUiRequestId == std::numeric_limits<std::uint64_t>::max()) {
    reportError(QStringLiteral("RequestIdExhausted"),
                QStringLiteral("The local core session must be restarted."),
                true);
    emit stateChanged();
    return;
  }

  m_cancellationRequested->store(false, std::memory_order_release);
  const std::uint64_t requestId = ++m_nextUiRequestId;
  m_activeUiRequestId = requestId;
  m_discardActiveResult = false;
  m_busy = true;
  emit stateChanged();

  CoreWorkerContext *const worker = m_workerContext;
  QPointer<Controller> guard(this);
  QMetaObject::invokeMethod(
      worker,
      [worker, guard, requestId, action, stringArgument, integerArgument,
       secondStringArgument] {
        Completion completion;
        completion.action = action;
        completion.stringArgument = stringArgument;
        completion.integerArgument = integerArgument;
        completion.secondStringArgument = secondStringArgument;
        completion.workerThreadCorrect =
            QThread::currentThread() == worker->thread();
        try {
          CoreSession &session = worker->session();
          switch (action) {
          case Action::InitializeStatus:
            completion.status = session.serviceStatus();
            break;
          case Action::CreateProfile:
            completion.snapshot = session.createProfile();
            break;
          case Action::ApproveSecondDevice:
            completion.snapshot = session.approveSecondDevice();
            break;
          case Action::UnlockProfile:
            completion.snapshot = session.unlockProfile();
            break;
          case Action::LockProfile:
            completion.snapshot = session.lockProfile();
            break;
          case Action::SelectRoom:
            completion.selectedRoom = session.selectRoom(stringArgument);
            break;
          case Action::TimelinePage:
            completion.timelinePage = session.timelinePage(
                integerArgument, kMaximumTimelinePageItems);
            break;
          case Action::SearchRoom:
            completion.search =
                session.searchRoom(stringArgument, kMaximumSearchResults);
            break;
          case Action::MarkRoomRead:
            completion.unread = session.markRoomRead();
            break;
          case Action::ComposerPreview:
            if (stringArgument == QStringLiteral("accessibility-check")) {
              completion.composer = session.composerPreview(
                  stringArgument,
                  {QStringLiteral("synthetic-image-metadata"),
                   QStringLiteral("synthetic-document-metadata")});
            } else if (stringArgument == QStringLiteral("retry-path-check")) {
              completion.composer = session.composerPreview(
                  stringArgument,
                  {QStringLiteral("synthetic-document-metadata")});
            } else if (stringArgument == QStringLiteral("status-check")) {
              completion.composer = session.composerPreview(stringArgument, {});
            } else {
              throw ClientError(
                  QStringLiteral("ProtocolViolation"),
                  QStringLiteral("The shell request was not representable."),
                  true);
            }
            break;
          case Action::StartAttachment:
            completion.attachment =
                session.startAttachment(stringArgument, secondStringArgument);
            break;
          case Action::GetAttachment:
            completion.attachment = session.getAttachment();
            break;
          case Action::AdvanceAttachment:
            completion.attachment = session.advanceAttachment();
            break;
          case Action::CancelAttachment:
            completion.attachment = session.cancelAttachment();
            break;
          case Action::RetryAttachment:
            completion.attachment = session.retryAttachment();
            break;
          case Action::VerifyContributionDisabled:
            session.verifyContributionDisabled(stringArgument);
            break;
          }
          completion.success = true;
        } catch (const ClientError &error) {
          completion.errorCode = error.code();
          completion.errorMessage = error.safeMessage();
          completion.errorTerminal = error.terminal();
        } catch (const std::exception &) {
          worker->close();
          completion.errorCode = QStringLiteral("Failure");
          completion.errorMessage =
              QStringLiteral("The local core action failed safely.");
          completion.errorTerminal = true;
        }

        if (guard.isNull()) {
          return;
        }
        QMetaObject::invokeMethod(
            guard,
            [guard, requestId, completion = std::move(completion)]() mutable {
              if (!guard.isNull()) {
                guard->finish(requestId, std::move(completion));
              }
            },
            Qt::QueuedConnection);
      },
      Qt::QueuedConnection);
}

void Controller::finish(const std::uint64_t requestId, Completion completion) {
  if (m_shuttingDown || requestId != m_activeUiRequestId || !m_busy) {
    return;
  }

  m_busy = false;
  m_activeUiRequestId = 0;
  if (m_discardActiveResult) {
    m_discardActiveResult = false;
    m_sessionAvailable = false;
    m_lockState = QStringLiteral("locked");
    clearProjectedContent();
    m_notice = QStringLiteral(
        "The pending local core call was cancelled; the session closed.");
    emit stateChanged();
    emit operationFinished(requestId);
    return;
  }

  if (!completion.workerThreadCorrect) {
    completion.success = false;
    completion.errorCode = QStringLiteral("ProtocolViolation");
    completion.errorMessage =
        QStringLiteral("The local core result used the wrong thread.");
    completion.errorTerminal = true;
  }

  try {
    if (!completion.success) {
      if (completion.action == Action::VerifyContributionDisabled &&
          completion.errorCode == QStringLiteral("MoratoriumActive")) {
        m_notice = completion.errorMessage;
      } else {
        reportError(completion.errorCode, completion.errorMessage,
                    completion.errorTerminal);
      }
    } else {
      switch (completion.action) {
      case Action::InitializeStatus:
        if (!completion.status.isExactExperimentalStatus()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        m_notice = QStringLiteral("Local-only experimental status verified; "
                                  "Linux remains unsupported.");
        break;
      case Action::CreateProfile:
        applySnapshot(completion.snapshot);
        m_notice = QStringLiteral("Synthetic profile created and locked.");
        break;
      case Action::ApproveSecondDevice:
        applySnapshot(completion.snapshot);
        m_notice = QStringLiteral("Synthetic second device approved.");
        break;
      case Action::UnlockProfile:
        applySnapshot(completion.snapshot);
        m_notice = QStringLiteral("Synthetic projections unlocked.");
        break;
      case Action::LockProfile:
        applySnapshot(completion.snapshot);
        m_notice = QStringLiteral(
            "Synthetic profile locked; projected content removed.");
        break;
      case Action::SelectRoom:
        clearRoomWorkflow();
        m_selectedRoomSelector = completion.selectedRoom.selector;
        m_selectedRoomTitle = completion.selectedRoom.title;
        m_selectedRoomUnreadCount = completion.selectedRoom.unreadCount;
        m_notice = QStringLiteral("Selected closed synthetic room: ") +
                   completion.selectedRoom.title + QStringLiteral(".");
        break;
      case Action::TimelinePage:
        if (locked() || !roomSelected()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        applyTimelinePage(completion.timelinePage, completion.integerArgument);
        m_notice =
            completion.integerArgument == 0
                ? QStringLiteral("Loaded synthetic timeline rows 0 through 63.")
                : QStringLiteral("Loaded the next bounded synthetic page.");
        break;
      case Action::SearchRoom:
        if (locked() || !roomSelected()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        applySearch(completion.search);
        m_notice =
            QStringLiteral("Loaded 20 closed synthetic search results for ") +
            completion.stringArgument + QStringLiteral(".");
        break;
      case Action::MarkRoomRead:
        if (locked() || !roomSelected()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        applyUnread(completion.unread);
        m_notice = QStringLiteral("Selected synthetic room marked read.");
        break;
      case Action::ComposerPreview:
        if (locked() || !roomSelected()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        applyComposer(completion.composer);
        m_notice = QStringLiteral(
            "Prepared one fixed local composer preview; nothing was sent.");
        break;
      case Action::StartAttachment:
        if (locked() || !roomSelected()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        applyAttachment(completion.attachment);
        m_notice = QStringLiteral(
            "Started one metadata-only synthetic attachment request.");
        break;
      case Action::GetAttachment:
        if (locked() || !roomSelected()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        applyAttachment(completion.attachment);
        m_notice = QStringLiteral(
            "Refreshed the retained synthetic attachment state.");
        break;
      case Action::AdvanceAttachment:
        if (locked() || !roomSelected()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        applyAttachment(completion.attachment);
        m_notice = QStringLiteral(
            "Advanced the synthetic attachment by one fixed step.");
        break;
      case Action::CancelAttachment:
        if (locked() || !roomSelected()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        applyAttachment(completion.attachment);
        m_notice = QStringLiteral(
            "Cancelled the retained synthetic attachment request.");
        break;
      case Action::RetryAttachment:
        if (locked() || !roomSelected()) {
          throw ClientError(QStringLiteral("ProtocolViolation"),
                            QStringLiteral("The core response was malformed."),
                            true);
        }
        applyAttachment(completion.attachment);
        m_notice = QStringLiteral(
            "Created one fresh bounded retry; the old retry was consumed.");
        break;
      case Action::VerifyContributionDisabled:
        throw ClientError(
            QStringLiteral("ProtocolViolation"),
            QStringLiteral(
                "The core host violated the mandatory contribution moratoria."),
            true);
      }
    }
  } catch (const ClientError &error) {
    reportError(error.code(), error.safeMessage(), error.terminal());
  } catch (const std::exception &) {
    reportError(QStringLiteral("Failure"),
                QStringLiteral("The local core action failed safely."), true);
  }

  emit stateChanged();
  emit operationFinished(requestId);
}

void Controller::applySnapshot(const Snapshot &snapshot) {
  m_lockState = snapshot.profile.lockState;
  m_approvalState = snapshot.profile.approval;
  m_recoveryWarning = snapshot.profile.recoveryWarning;
  clearProjectedContent();
  if (snapshot.profile.locked()) {
    return;
  }

  m_communityTitle = snapshot.communityTitle;
  for (qsizetype index = 0; index < snapshot.rooms.size(); ++index) {
    const RoomView &room = snapshot.rooms.at(index);
    QVariantMap item;
    item.insert(QStringLiteral("selector"), roomSelectors().at(index));
    item.insert(QStringLiteral("title"), room.title);
    item.insert(QStringLiteral("unreadCount"),
                QVariant::fromValue<qulonglong>(room.unreadCount));
    m_rooms.push_back(item);
  }
  for (const TimelineItemView &timelineItem : snapshot.timeline) {
    QVariantMap item;
    item.insert(QStringLiteral("ordinal"),
                QVariant::fromValue<qulonglong>(timelineItem.ordinal));
    item.insert(QStringLiteral("kind"), timelineItem.kind);
    item.insert(QStringLiteral("accessibleLabel"),
                timelineItem.accessibleLabel);
    m_timeline.push_back(item);
  }
  for (const ContributionView &contribution : snapshot.contributions) {
    QVariantMap item;
    item.insert(QStringLiteral("resource"), contribution.resource);
    item.insert(QStringLiteral("enabled"), contribution.enabled);
    item.insert(QStringLiteral("explanation"), contribution.explanation);
    m_contributions.push_back(item);
  }
}

void Controller::redactForLockAttempt() {
  m_lockState = QStringLiteral("locked");
  clearProjectedContent();
  m_notice = QStringLiteral("Lock requested; projected content removed.");
  emit stateChanged();
}

void Controller::cancelPendingAndRedact() {
  if (m_discardActiveResult) {
    return;
  }
  m_discardActiveResult = true;
  m_sessionAvailable = false;
  m_cancellationRequested->store(true, std::memory_order_release);
  m_lockState = QStringLiteral("locked");
  clearProjectedContent();
  m_notice = QStringLiteral("Cancellation requested; projected content removed "
                            "and the session is closing.");
  requestWorkerClose();
  emit stateChanged();
}

void Controller::requestWorkerClose() {
  if (m_workerCloseRequested) {
    return;
  }
  m_workerCloseRequested = true;
  ++m_workerCloseRequestCount;
  CoreWorkerContext *const worker = m_workerContext;
  if (worker == nullptr) {
    return;
  }
  QMetaObject::invokeMethod(
      worker, [worker] { worker->close(); }, Qt::QueuedConnection);
}

void Controller::applyTimelinePage(const TimelinePageView &page,
                                   const std::uint64_t requestedStart) {
  m_timeline.clear();
  for (const TimelineItemView &timelineItem : page.items) {
    QVariantMap item;
    item.insert(QStringLiteral("ordinal"),
                QVariant::fromValue<qulonglong>(timelineItem.ordinal));
    item.insert(QStringLiteral("kind"), timelineItem.kind);
    item.insert(QStringLiteral("accessibleLabel"),
                timelineItem.accessibleLabel);
    m_timeline.push_back(item);
  }
  m_pageStart = requestedStart;
  m_nextPageStart = page.nextStart;
  m_pageHasMore = page.hasMore;
}

void Controller::applySearch(const SearchView &search) {
  m_searchResults.clear();
  for (const TimelineItemView &searchItem : search.items) {
    QVariantMap item;
    item.insert(QStringLiteral("ordinal"),
                QVariant::fromValue<qulonglong>(searchItem.ordinal));
    item.insert(QStringLiteral("kind"), searchItem.kind);
    item.insert(QStringLiteral("accessibleLabel"), searchItem.accessibleLabel);
    m_searchResults.push_back(item);
  }
}

void Controller::applyUnread(const UnreadView &unread) {
  if (unread.rooms.size() != m_rooms.size()) {
    throw ClientError(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."), true);
  }
  for (qsizetype index = 0; index < unread.rooms.size(); ++index) {
    QVariantMap item = m_rooms.at(index).toMap();
    item.insert(
        QStringLiteral("unreadCount"),
        QVariant::fromValue<qulonglong>(unread.rooms.at(index).unreadCount));
    m_rooms[index] = item;
    if (unread.rooms.at(index).selector == m_selectedRoomSelector) {
      m_selectedRoomUnreadCount = unread.rooms.at(index).unreadCount;
    }
  }
}

void Controller::applyComposer(const ComposerViewV3 &composer) {
  if (composer.roomSelector != m_selectedRoomSelector ||
      !composerTemplateSelectorsV3().contains(composer.templateSelector)) {
    throw ClientError(QStringLiteral("ProtocolViolation"),
                      QStringLiteral("The core response was malformed."), true);
  }
  m_composerTemplate = composer.templateSelector;
  m_composerAttachments.clear();
  for (const AttachmentViewV3 &attachment : composer.attachments) {
    QVariantMap item;
    item.insert(QStringLiteral("kind"), attachment.kind);
    item.insert(QStringLiteral("displayName"), attachment.displayName);
    item.insert(QStringLiteral("mediaType"), attachment.mediaType);
    item.insert(QStringLiteral("declaredSizeBytes"),
                QVariant::fromValue<qulonglong>(attachment.declaredSizeBytes));
    m_composerAttachments.push_back(item);
  }
}

void Controller::applyAttachment(const AttachmentViewV3 &attachment) {
  m_attachmentKind = attachment.kind;
  m_attachmentDisplayName = attachment.displayName;
  m_attachmentMediaType = attachment.mediaType;
  m_attachmentDeclaredSizeBytes = attachment.declaredSizeBytes;
  m_attachmentProgressBasisPoints = attachment.state.progressBasisPoints;
  m_attachmentFailureCode = attachment.state.failureCode;
  m_attachmentRetryable = attachment.state.retryable;
  switch (attachment.state.kind) {
  case AttachmentStateKindV3::Queued:
    m_attachmentStatus = QStringLiteral("queued");
    break;
  case AttachmentStateKindV3::InProgress:
    m_attachmentStatus = QStringLiteral("in-progress");
    break;
  case AttachmentStateKindV3::Ready:
    m_attachmentStatus = QStringLiteral("ready");
    break;
  case AttachmentStateKindV3::Cancelled:
    m_attachmentStatus = QStringLiteral("cancelled");
    break;
  case AttachmentStateKindV3::Failed:
    m_attachmentStatus = QStringLiteral("failed");
    break;
  }
}

void Controller::clearRoomWorkflow() {
  m_timeline.clear();
  m_searchResults.clear();
  m_composerTemplate.clear();
  m_composerAttachments.clear();
  m_attachmentKind.clear();
  m_attachmentDisplayName.clear();
  m_attachmentMediaType.clear();
  m_attachmentDeclaredSizeBytes = 0;
  m_attachmentStatus.clear();
  m_attachmentProgressBasisPoints = 0;
  m_attachmentFailureCode.clear();
  m_attachmentRetryable = false;
  m_pageHasMore = false;
  m_pageStart = 0;
  m_nextPageStart = 0;
}

void Controller::clearProjectedContent() {
  m_communityTitle.clear();
  m_selectedRoomTitle.clear();
  m_selectedRoomSelector.clear();
  m_selectedRoomUnreadCount = 0;
  m_rooms.clear();
  clearRoomWorkflow();
  m_contributions.clear();
}

void Controller::reportError(const QString &code, const QString &safeMessage,
                             const bool terminal) {
  m_notice = safeMessage;
  if (terminal || code == QStringLiteral("ProfileLocked")) {
    if (terminal) {
      m_sessionAvailable = false;
      m_cancellationRequested->store(true, std::memory_order_release);
      requestWorkerClose();
    }
    m_lockState = QStringLiteral("locked");
    clearProjectedContent();
  }
}

} // namespace Wobbegong
