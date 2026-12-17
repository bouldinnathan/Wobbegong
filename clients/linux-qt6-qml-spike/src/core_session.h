#pragma once

#include "protocol_v3.h"

#include <QProcess>
#include <QString>

#include <atomic>
#include <cstdint>
#include <memory>

namespace Wobbegong {

inline constexpr int kMinimumCoreCallTimeoutMilliseconds = 10;
inline constexpr int kMaximumCoreCallTimeoutMilliseconds = 30'000;

class CoreSession final {
public:
  /// Pins and starts the child, then serves fixed-deadline protocol calls.
  ///
  /// Constructor filesystem reads and process startup are not covered by a
  /// protocol-call deadline. Cancellation is checked before and after this
  /// initialization but cannot interrupt an already-blocked filesystem call.
  explicit CoreSession(
      const QString &absoluteCoreHostPath, int callTimeoutMilliseconds = 3'000,
      std::shared_ptr<std::atomic_bool> cancellationRequested = {});
  ~CoreSession();

  CoreSession(const CoreSession &) = delete;
  CoreSession &operator=(const CoreSession &) = delete;
  CoreSession(CoreSession &&) = delete;
  CoreSession &operator=(CoreSession &&) = delete;

  [[nodiscard]] ServiceStatus serviceStatus();
  [[nodiscard]] Snapshot createProfile();
  [[nodiscard]] Snapshot approveSecondDevice();
  [[nodiscard]] Snapshot unlockProfile();
  [[nodiscard]] Snapshot lockProfile();
  [[nodiscard]] SelectedRoomView selectRoom(const QString &selector);
  [[nodiscard]] TimelinePageView timelinePage(std::uint64_t start,
                                              std::uint64_t count);
  [[nodiscard]] SearchView searchRoom(const QString &term,
                                      std::uint64_t maximumResults);
  [[nodiscard]] UnreadView markRoomRead();
  [[nodiscard]] ComposerViewV3
  composerPreview(const QString &templateSelector,
                  const QVector<QString> &attachmentKinds);
  [[nodiscard]] AttachmentViewV3 startAttachment(const QString &attachmentKind,
                                                 const QString &completion);
  [[nodiscard]] AttachmentViewV3 getAttachment();
  [[nodiscard]] AttachmentViewV3 advanceAttachment();
  [[nodiscard]] AttachmentViewV3 cancelAttachment();
  [[nodiscard]] AttachmentViewV3 retryAttachment();
  void verifyContributionDisabled(const QString &resource);

  void close() noexcept;
  /// Requests fail-closed cancellation from another thread.
  ///
  /// Cancellation is deliberately terminal for this experimental serialized
  /// boundary. The owner thread observes the atomic request, closes the child,
  /// and returns exactly one `CoreCancelled` result. This method never touches
  /// the thread-affine `QProcess` itself.
  void requestCancellation() noexcept;
  [[nodiscard]] bool closed() const noexcept;
  [[nodiscard]] QByteArray hostImageSha256() const;
  [[nodiscard]] qint64 processGroupId() const noexcept;
  [[nodiscard]] bool processGroupAlive() const noexcept;

private:
  [[nodiscard]] JsonValue call(const QString &operation,
                               const QString &stringArgument = {},
                               std::uint64_t firstInteger = 0,
                               std::uint64_t secondInteger = 0,
                               const QString &secondStringArgument = {},
                               const QVector<QString> &stringListArgument = {});
  [[nodiscard]] Snapshot snapshotCall(const QString &operation,
                                      const QString &expectedLockState,
                                      const QString &expectedApproval);
  void writeFrame(const QByteArray &payload);
  [[nodiscard]] QByteArray readFrame();
  [[nodiscard]] QByteArray readExact(qsizetype size);
  [[nodiscard]] int remainingMilliseconds() const;
  void checkCancellation();
  [[noreturn]] void terminalFailure(const QString &code,
                                    const QString &message);

  std::unique_ptr<QProcess> m_process;
  QByteArray m_hostImageSha256;
  QString m_selectedRoomSelector;
  QString m_currentAttachmentCompletion;
  AttachmentViewV3 m_currentAttachment;
  QVector<std::uint64_t> m_unreadCounts;
  std::uint64_t m_requestId = 0;
  bool m_attachmentCapacityExhausted = false;
  bool m_busy = false;
  bool m_closed = false;
  bool m_hasCurrentAttachment = false;
  bool m_profileUnlocked = false;
  int m_callTimeoutMilliseconds = 3'000;
  std::shared_ptr<std::atomic_bool> m_cancellationRequested;
  qint64 m_deadlineNanoseconds = 0;
  qint64 m_processId = -1;
  qint64 m_processGroupId = -1;
};

} // namespace Wobbegong
