#pragma once

#include "core_session.h"

#include <QObject>
#include <QString>
#include <QVariantList>

#include <atomic>
#include <cstdint>
#include <memory>

class QThread;

namespace Wobbegong {

class CoreWorkerContext;

/// UI-thread projection for the bounded Qt/QML pre-probe.
///
/// Lazy CoreSession construction and every subsequent protocol call run on one
/// dedicated worker thread. The controller admits exactly one action at a time
/// and has no pending-action queue. Owned results return through one queued
/// functor and are applied only if their request identifier is still current.
/// The protocol deadline begins after construction; filesystem pin/copy and
/// process startup therefore remain a separately documented first-launch gap.
class Controller final : public QObject {
  Q_OBJECT
  Q_PROPERTY(QString notice READ notice NOTIFY stateChanged)
  Q_PROPERTY(QString lockState READ lockState NOTIFY stateChanged)
  Q_PROPERTY(QString approvalState READ approvalState NOTIFY stateChanged)
  Q_PROPERTY(
      QString recoveryWarning READ recoveryWarningText NOTIFY stateChanged)
  Q_PROPERTY(QString communityTitle READ communityTitleText NOTIFY stateChanged)
  Q_PROPERTY(
      QString selectedRoomTitle READ selectedRoomTitle NOTIFY stateChanged)
  Q_PROPERTY(QString selectedRoomSelector READ selectedRoomSelector NOTIFY
                 stateChanged)
  Q_PROPERTY(qulonglong selectedRoomUnreadCount READ selectedRoomUnreadCount
                 NOTIFY stateChanged)
  Q_PROPERTY(QVariantList rooms READ rooms NOTIFY stateChanged)
  Q_PROPERTY(QVariantList timeline READ timeline NOTIFY stateChanged)
  Q_PROPERTY(QVariantList searchResults READ searchResults NOTIFY stateChanged)
  Q_PROPERTY(QString composerTemplate READ composerTemplate NOTIFY stateChanged)
  Q_PROPERTY(QVariantList composerAttachments READ composerAttachments NOTIFY
                 stateChanged)
  Q_PROPERTY(bool attachmentPresent READ attachmentPresent NOTIFY stateChanged)
  Q_PROPERTY(QString attachmentKind READ attachmentKind NOTIFY stateChanged)
  Q_PROPERTY(QString attachmentDisplayName READ attachmentDisplayName NOTIFY
                 stateChanged)
  Q_PROPERTY(
      QString attachmentMediaType READ attachmentMediaType NOTIFY stateChanged)
  Q_PROPERTY(qulonglong attachmentDeclaredSizeBytes READ
                 attachmentDeclaredSizeBytes NOTIFY stateChanged)
  Q_PROPERTY(QString attachmentStatus READ attachmentStatus NOTIFY stateChanged)
  Q_PROPERTY(qulonglong attachmentProgressBasisPoints READ
                 attachmentProgressBasisPoints NOTIFY stateChanged)
  Q_PROPERTY(QString attachmentFailureCode READ attachmentFailureCode NOTIFY
                 stateChanged)
  Q_PROPERTY(bool attachmentPending READ attachmentPending NOTIFY stateChanged)
  Q_PROPERTY(
      bool attachmentRetryable READ attachmentRetryable NOTIFY stateChanged)
  Q_PROPERTY(QVariantList contributions READ contributions NOTIFY stateChanged)
  Q_PROPERTY(bool roomSelected READ roomSelected NOTIFY stateChanged)
  Q_PROPERTY(bool pageHasMore READ pageHasMore NOTIFY stateChanged)
  Q_PROPERTY(qulonglong pageStart READ pageStart NOTIFY stateChanged)
  Q_PROPERTY(qulonglong nextPageStart READ nextPageStart NOTIFY stateChanged)
  Q_PROPERTY(bool locked READ locked NOTIFY stateChanged)
  Q_PROPERTY(bool sessionAvailable READ sessionAvailable NOTIFY stateChanged)
  Q_PROPERTY(bool busy READ busy NOTIFY stateChanged)

public:
  explicit Controller(const QString &absoluteCoreHostPath,
                      int callTimeoutMilliseconds = 3'000,
                      QObject *parent = nullptr);
  ~Controller() override;

  Controller(const Controller &) = delete;
  Controller &operator=(const Controller &) = delete;
  Controller(Controller &&) = delete;
  Controller &operator=(Controller &&) = delete;

  [[nodiscard]] QString notice() const;
  [[nodiscard]] QString lockState() const;
  [[nodiscard]] QString approvalState() const;
  [[nodiscard]] QString recoveryWarningText() const;
  [[nodiscard]] QString communityTitleText() const;
  [[nodiscard]] QString selectedRoomTitle() const;
  [[nodiscard]] QString selectedRoomSelector() const;
  [[nodiscard]] qulonglong selectedRoomUnreadCount() const noexcept;
  [[nodiscard]] QVariantList rooms() const;
  [[nodiscard]] QVariantList timeline() const;
  [[nodiscard]] QVariantList searchResults() const;
  [[nodiscard]] QString composerTemplate() const;
  [[nodiscard]] QVariantList composerAttachments() const;
  [[nodiscard]] bool attachmentPresent() const noexcept;
  [[nodiscard]] QString attachmentKind() const;
  [[nodiscard]] QString attachmentDisplayName() const;
  [[nodiscard]] QString attachmentMediaType() const;
  [[nodiscard]] qulonglong attachmentDeclaredSizeBytes() const noexcept;
  [[nodiscard]] QString attachmentStatus() const;
  [[nodiscard]] qulonglong attachmentProgressBasisPoints() const noexcept;
  [[nodiscard]] QString attachmentFailureCode() const;
  [[nodiscard]] bool attachmentPending() const noexcept;
  [[nodiscard]] bool attachmentRetryable() const noexcept;
  [[nodiscard]] QVariantList contributions() const;
  [[nodiscard]] bool roomSelected() const noexcept;
  [[nodiscard]] bool pageHasMore() const noexcept;
  [[nodiscard]] qulonglong pageStart() const noexcept;
  [[nodiscard]] qulonglong nextPageStart() const noexcept;
  [[nodiscard]] bool locked() const noexcept;
  [[nodiscard]] bool sessionAvailable() const noexcept;
  [[nodiscard]] bool busy() const noexcept;
#if defined(WOBBEGONG_QT_ASYNC_TESTING)
  [[nodiscard]] qulonglong closeRequestCountForTesting() const noexcept;
#endif

public slots:
  void initializeStatus();
  void createProfile();
  void approveSecondDevice();
  void unlockProfile();
  void lockProfile();
  void selectRoom(const QString &selector);
  void loadFirstPage();
  void loadNextPage();
  void searchRoom(const QString &term);
  void markRoomRead();
  void previewFixedComposer();
  void previewRetryPathComposer();
  void previewEmptyStatusComposer();
  void startSuccessfulImageAttachment();
  void startRetryableDocumentAttachment();
  void refreshAttachment();
  void advanceAttachment();
  void cancelAttachmentRequest();
  void retryAttachment();
  void verifyContributionDisabled(const QString &resource);
  /// Cancels the one pending boundary call and terminally closes the session.
  ///
  /// This is fail-closed session cancellation, not transactional rollback of a
  /// mutating operation that may already have completed in the child.
  void cancelPending();

signals:
  void stateChanged();
  /// Emitted exactly once on the controller/UI thread for every admitted call.
  void operationFinished(qulonglong requestId);

private:
  enum class Action {
    InitializeStatus,
    CreateProfile,
    ApproveSecondDevice,
    UnlockProfile,
    LockProfile,
    SelectRoom,
    TimelinePage,
    SearchRoom,
    MarkRoomRead,
    ComposerPreview,
    StartAttachment,
    GetAttachment,
    AdvanceAttachment,
    CancelAttachment,
    RetryAttachment,
    VerifyContributionDisabled,
  };

  struct Completion final {
    Action action = Action::InitializeStatus;
    ServiceStatus status;
    Snapshot snapshot;
    SelectedRoomView selectedRoom;
    TimelinePageView timelinePage;
    SearchView search;
    UnreadView unread;
    ComposerViewV3 composer;
    AttachmentViewV3 attachment;
    QString stringArgument;
    QString secondStringArgument;
    std::uint64_t integerArgument = 0;
    QString errorCode;
    QString errorMessage;
    bool errorTerminal = false;
    bool success = false;
    bool workerThreadCorrect = false;
  };

  void dispatch(Action action, const QString &stringArgument = {},
                std::uint64_t integerArgument = 0,
                const QString &secondStringArgument = {});
  void finish(std::uint64_t requestId, Completion completion);
  void applySnapshot(const Snapshot &snapshot);
  void redactForLockAttempt();
  void cancelPendingAndRedact();
  void requestWorkerClose();
  void applyTimelinePage(const TimelinePageView &page,
                         std::uint64_t requestedStart);
  void applySearch(const SearchView &search);
  void applyUnread(const UnreadView &unread);
  void applyComposer(const ComposerViewV3 &composer);
  void applyAttachment(const AttachmentViewV3 &attachment);
  void clearRoomWorkflow();
  void clearProjectedContent();
  void reportError(const QString &code, const QString &safeMessage,
                   bool terminal);

  int m_callTimeoutMilliseconds = 3'000;
  int m_shutdownWaitMilliseconds = 4'000;
  std::shared_ptr<std::atomic_bool> m_cancellationRequested;
  QThread *m_workerThread = nullptr;
  CoreWorkerContext *m_workerContext = nullptr;
  QString m_notice =
      QStringLiteral("Synthetic local spike; no profile exists.");
  QString m_lockState = QStringLiteral("none");
  QString m_approvalState = QStringLiteral("none");
  QString m_recoveryWarning;
  QString m_communityTitle;
  QString m_selectedRoomTitle;
  QString m_selectedRoomSelector;
  std::uint64_t m_selectedRoomUnreadCount = 0;
  QVariantList m_rooms;
  QVariantList m_timeline;
  QVariantList m_searchResults;
  QString m_composerTemplate;
  QVariantList m_composerAttachments;
  QString m_attachmentKind;
  QString m_attachmentDisplayName;
  QString m_attachmentMediaType;
  std::uint64_t m_attachmentDeclaredSizeBytes = 0;
  QString m_attachmentStatus;
  std::uint64_t m_attachmentProgressBasisPoints = 0;
  QString m_attachmentFailureCode;
  bool m_attachmentRetryable = false;
  QVariantList m_contributions;
  bool m_pageHasMore = false;
  std::uint64_t m_pageStart = 0;
  std::uint64_t m_nextPageStart = 0;
  std::uint64_t m_nextUiRequestId = 0;
  std::uint64_t m_activeUiRequestId = 0;
  bool m_busy = false;
  bool m_discardActiveResult = false;
  bool m_sessionAvailable = true;
  bool m_shuttingDown = false;
  bool m_workerCloseRequested = false;
  std::uint64_t m_workerCloseRequestCount = 0;
};

} // namespace Wobbegong
