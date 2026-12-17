#include "controller.h"
#include "core_session.h"
#include "protocol.h"

#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEvent>
#include <QEventLoop>
#include <QGuiApplication>
#include <QLibraryInfo>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickWindow>
#include <QTextStream>
#include <QThread>
#include <QUrl>
#include <QVariantMap>

#include <atomic>
#include <memory>

namespace {

using Wobbegong::ClientError;
using Wobbegong::Controller;

QString selfTestStage = QStringLiteral("startup");

std::atomic_uint qmlDiagnosticCount = 0;
QtMessageHandler previousMessageHandler = nullptr;

void countQmlDiagnostics(const QtMsgType type, const QMessageLogContext &,
                         const QString &) {
  if (type == QtWarningMsg || type == QtCriticalMsg || type == QtFatalMsg) {
    qmlDiagnosticCount.fetch_add(1, std::memory_order_relaxed);
  }
}

class QmlDiagnosticCapture final {
public:
  QmlDiagnosticCapture() {
    qmlDiagnosticCount.store(0, std::memory_order_relaxed);
    previousMessageHandler = qInstallMessageHandler(countQmlDiagnostics);
  }

  ~QmlDiagnosticCapture() {
    qInstallMessageHandler(previousMessageHandler);
    previousMessageHandler = nullptr;
  }

  QmlDiagnosticCapture(const QmlDiagnosticCapture &) = delete;
  QmlDiagnosticCapture &operator=(const QmlDiagnosticCapture &) = delete;

  [[nodiscard]] bool clean() const noexcept {
    return qmlDiagnosticCount.load(std::memory_order_relaxed) == 0;
  }
};

[[noreturn]] void selfTestFailure() {
  throw ClientError(
      QStringLiteral("SelfTestFailure"),
      QStringLiteral("The deterministic Qt Linux self-test failed at: ") +
          selfTestStage,
      true);
}

void require(const bool condition) {
  if (!condition) {
    selfTestFailure();
  }
}

qsizetype countVisualObjects(const QQuickItem *root,
                             const QString &objectName) {
  if (root == nullptr) {
    return 0;
  }
  qsizetype count = root->objectName() == objectName ? 1 : 0;
  for (const QQuickItem *child : root->childItems()) {
    count += countVisualObjects(child, objectName);
  }
  return count;
}

void waitForIdle(Controller &controller, QGuiApplication &application) {
  QElapsedTimer timer;
  timer.start();
  while (controller.busy() && timer.elapsed() < 5'000) {
    application.processEvents(QEventLoop::AllEvents, 25);
    QThread::msleep(1);
  }
  application.processEvents(QEventLoop::AllEvents, 25);
  require(!controller.busy());
}

void requireTimelineRange(const QVariantList &items, const qulonglong first) {
  require(items.size() ==
          static_cast<qsizetype>(Wobbegong::kMaximumTimelinePageItems));
  for (qsizetype index = 0; index < items.size(); ++index) {
    const QVariantMap item = items.at(index).toMap();
    require(item.value(QStringLiteral("ordinal")).toULongLong() ==
            first + static_cast<qulonglong>(index));
  }
}

void hardenQmlEngine(QQmlApplicationEngine &engine) {
  engine.setImportPathList({
      QStringLiteral(":/qml"),
      QLibraryInfo::path(QLibraryInfo::QmlImportsPath),
  });
}

bool loadEmbeddedQml(QQmlApplicationEngine &engine, Controller &controller) {
  hardenQmlEngine(engine);
  engine.rootContext()->setContextProperty(QStringLiteral("controller"),
                                           &controller);
  const QUrl mainUrl(QStringLiteral("qrc:/qml/Main.qml"));
  engine.load(mainUrl);
  return engine.rootObjects().size() == 1;
}

} // namespace

int main(int argc, char *argv[]) {
  qputenv("QML_DISABLE_DISK_CACHE", QByteArrayLiteral("1"));
  qputenv("QSG_RHI_DISABLE_DISK_CACHE", QByteArrayLiteral("1"));
  qunsetenv("QML_XHR_ALLOW_FILE_READ");
  qunsetenv("QML_XHR_ALLOW_FILE_WRITE");

  QGuiApplication application(argc, argv);
  QCoreApplication::setLibraryPaths(
      {QLibraryInfo::path(QLibraryInfo::PluginsPath)});
  if (!QDir::setCurrent(QStringLiteral("/"))) {
    QTextStream(stderr)
        << "The Qt Linux spike could not enter its fixed directory.\n";
    return 1;
  }
  QCoreApplication::setApplicationName(
      QStringLiteral("Wobbegong Qt Linux spike"));
  QCoreApplication::setOrganizationName(
      QStringLiteral("Wobbegong experimental"));

  QCommandLineParser parser;
  parser.setApplicationDescription(
      QStringLiteral("Local synthetic Qt 6/QML Linux candidate pre-probe"));
  parser.addHelpOption();
  const QCommandLineOption coreHostOption(
      QStringLiteral("core-host"),
      QStringLiteral(
          "Canonical absolute path to the regular synthetic Rust stdio host."),
      QStringLiteral("absolute-path"),
      QStringLiteral("/usr/lib/wobbegong/wobbegong-client-core-host"));
  const QCommandLineOption selfTestOption(
      QStringLiteral("self-test"),
      QStringLiteral(
          "Exercise embedded QML and the full real-host synthetic lifecycle."));
  parser.addOption(coreHostOption);
  parser.addOption(selfTestOption);
  parser.process(application);
  if (!parser.positionalArguments().isEmpty()) {
    QTextStream(stderr) << "Unexpected positional argument.\n";
    return 2;
  }

  try {
    if (parser.isSet(selfTestOption)) {
      Controller controller(parser.value(coreHostOption));
      selfTestStage = QStringLiteral("status");
      controller.initializeStatus();
      waitForIdle(controller, application);
      require(controller.sessionAvailable());

      selfTestStage = QStringLiteral("create-profile");
      controller.createProfile();
      waitForIdle(controller, application);
      require(controller.locked());
      require(controller.approvalState() == QStringLiteral("pending"));

      selfTestStage = QStringLiteral("approve-device");
      controller.approveSecondDevice();
      waitForIdle(controller, application);
      require(controller.locked());
      require(controller.approvalState() == QStringLiteral("approved"));

      selfTestStage = QStringLiteral("unlock-profile");
      controller.unlockProfile();
      waitForIdle(controller, application);
      selfTestStage = QStringLiteral("controller-unlocked");
      require(!controller.locked());
      require(controller.rooms().size() == Wobbegong::roomTitles().size());
      require(controller.timeline().size() ==
              Wobbegong::timelineKinds().size());
      require(controller.contributions().size() ==
              Wobbegong::contributionResources().size());

      selfTestStage = QStringLiteral("select-room");
      controller.selectRoom(QStringLiteral("synthetic-general"));
      waitForIdle(controller, application);
      require(controller.roomSelected());
      require(controller.selectedRoomSelector() ==
              QStringLiteral("synthetic-general"));
      require(controller.selectedRoomTitle() ==
              QStringLiteral("Synthetic general"));
      require(controller.selectedRoomUnreadCount() == 5);

      selfTestStage = QStringLiteral("first-page");
      controller.loadFirstPage();
      waitForIdle(controller, application);
      requireTimelineRange(controller.timeline(), 0);
      require(controller.pageStart() == 0 && controller.nextPageStart() == 64 &&
              controller.pageHasMore());

      selfTestStage = QStringLiteral("second-page");
      controller.loadNextPage();
      waitForIdle(controller, application);
      requireTimelineRange(controller.timeline(), 64);
      require(controller.pageStart() == 64 &&
              controller.nextPageStart() == 128 && controller.pageHasMore());

      selfTestStage = QStringLiteral("closed-search");
      controller.searchRoom(QStringLiteral("attachment"));
      waitForIdle(controller, application);
      require(controller.searchResults().size() ==
              static_cast<qsizetype>(Wobbegong::kMaximumSearchResults));
      for (qsizetype index = 0; index < controller.searchResults().size();
           ++index) {
        const QVariantMap item = controller.searchResults().at(index).toMap();
        require(item.value(QStringLiteral("ordinal")).toULongLong() ==
                1 + 3 * static_cast<qulonglong>(index));
        require(item.value(QStringLiteral("kind")).toString() ==
                QStringLiteral("attachment"));
      }

      selfTestStage = QStringLiteral("mark-read");
      controller.markRoomRead();
      waitForIdle(controller, application);
      require(controller.selectedRoomUnreadCount() == 0);
      require(controller.rooms()
                  .at(0)
                  .toMap()
                  .value(QStringLiteral("unreadCount"))
                  .toULongLong() == 0);

      selfTestStage = QStringLiteral("fixed-composer-preview");
      controller.previewFixedComposer();
      waitForIdle(controller, application);
      require(controller.composerTemplate() ==
              QStringLiteral("accessibility-check"));
      require(controller.composerAttachments().size() == 2);

      selfTestStage = QStringLiteral("attachment-success-start");
      controller.startSuccessfulImageAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentPresent());
      require(controller.attachmentKind() ==
              QStringLiteral("synthetic-image-metadata"));
      require(controller.attachmentStatus() == QStringLiteral("queued"));
      require(controller.attachmentProgressBasisPoints() == 0);

      selfTestStage = QStringLiteral("attachment-pending-no-amplification");
      controller.startRetryableDocumentAttachment();
      waitForIdle(controller, application);
      require(controller.notice() ==
              QStringLiteral("A synthetic attachment request is "
                             "already pending."));
      require(controller.attachmentKind() ==
              QStringLiteral("synthetic-image-metadata"));
      require(controller.attachmentStatus() == QStringLiteral("queued"));

      selfTestStage = QStringLiteral("attachment-progress");
      controller.advanceAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentStatus() == QStringLiteral("in-progress"));
      require(controller.attachmentProgressBasisPoints() == 2'500);
      controller.refreshAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentProgressBasisPoints() == 2'500);

      selfTestStage = QStringLiteral("attachment-cancel");
      controller.cancelAttachmentRequest();
      waitForIdle(controller, application);
      require(controller.attachmentStatus() == QStringLiteral("cancelled"));
      require(!controller.attachmentPending());
      controller.refreshAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentStatus() == QStringLiteral("cancelled"));

      selfTestStage = QStringLiteral("retry-composer-preview");
      controller.previewRetryPathComposer();
      waitForIdle(controller, application);
      require(controller.composerTemplate() ==
              QStringLiteral("retry-path-check"));
      require(controller.composerAttachments().size() == 1);

      selfTestStage = QStringLiteral("attachment-failure-start");
      controller.startRetryableDocumentAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentKind() ==
              QStringLiteral("synthetic-document-metadata"));
      require(controller.attachmentStatus() == QStringLiteral("queued"));
      for (const qulonglong progress : {2'500ULL, 5'000ULL, 7'500ULL}) {
        controller.advanceAttachment();
        waitForIdle(controller, application);
        require(controller.attachmentStatus() == QStringLiteral("in-progress"));
        require(controller.attachmentProgressBasisPoints() == progress);
      }
      controller.advanceAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentStatus() == QStringLiteral("failed"));
      require(controller.attachmentFailureCode() ==
              QStringLiteral("synthetic-transient"));
      require(controller.attachmentRetryable());
      controller.refreshAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentRetryable());

      selfTestStage = QStringLiteral("attachment-one-use-retry");
      controller.retryAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentStatus() == QStringLiteral("queued"));
      require(!controller.attachmentRetryable());
      controller.retryAttachment();
      waitForIdle(controller, application);
      require(controller.notice() ==
              QStringLiteral("The synthetic attachment request is "
                             "not retryable."));
      require(controller.attachmentStatus() == QStringLiteral("queued"));

      selfTestStage = QStringLiteral("attachment-retry-ready");
      for (const qulonglong progress : {2'500ULL, 5'000ULL, 7'500ULL}) {
        controller.advanceAttachment();
        waitForIdle(controller, application);
        require(controller.attachmentStatus() == QStringLiteral("in-progress"));
        require(controller.attachmentProgressBasisPoints() == progress);
      }
      controller.advanceAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentStatus() == QStringLiteral("ready"));
      require(controller.attachmentProgressBasisPoints() == 10'000);
      controller.refreshAttachment();
      waitForIdle(controller, application);
      require(controller.attachmentStatus() == QStringLiteral("ready"));

      for (const QString &resource : Wobbegong::contributionResources()) {
        selfTestStage = QStringLiteral("moratorium-") + resource;
        controller.verifyContributionDisabled(resource);
        waitForIdle(controller, application);
        require(controller.notice() ==
                QStringLiteral("Both independent moratoria remain active."));
        require(controller.sessionAvailable());
      }

      QmlDiagnosticCapture diagnosticCapture;
      {
        QQmlApplicationEngine engine;
        selfTestStage = QStringLiteral("qml-load-unlocked");
        require(loadEmbeddedQml(engine, controller));
        application.processEvents();
        selfTestStage = QStringLiteral("qml-unlocked-tree");
        QObject *root = engine.rootObjects().constFirst();
        QObject *unlockedLoader =
            root->findChild<QObject *>(QStringLiteral("unlockedLoader"));
        selfTestStage = QStringLiteral("qml-loader-found");
        require(unlockedLoader != nullptr);
        selfTestStage = QStringLiteral("qml-loader-mounted");
        QQuickItem *unlockedContent = qobject_cast<QQuickItem *>(
            unlockedLoader->property("item").value<QObject *>());
        require(unlockedContent != nullptr);
        selfTestStage = QStringLiteral("qml-room-delegates");
        require(countVisualObjects(unlockedContent,
                                   QStringLiteral("roomDelegate")) ==
                Wobbegong::roomTitles().size());
        selfTestStage = QStringLiteral("qml-timeline-delegates");
        require(countVisualObjects(unlockedContent,
                                   QStringLiteral("timelineDelegate")) ==
                static_cast<qsizetype>(Wobbegong::kMaximumTimelinePageItems));
        selfTestStage = QStringLiteral("qml-search-delegates");
        require(countVisualObjects(unlockedContent,
                                   QStringLiteral("searchDelegate")) ==
                static_cast<qsizetype>(Wobbegong::kMaximumSearchResults));
        selfTestStage = QStringLiteral("qml-composer-attachment-delegates");
        require(countVisualObjects(
                    unlockedContent,
                    QStringLiteral("composerAttachmentDelegate")) == 1);
        selfTestStage = QStringLiteral("qml-contribution-delegates");
        require(countVisualObjects(unlockedContent,
                                   QStringLiteral("contributionDelegate")) ==
                Wobbegong::contributionResources().size());

        selfTestStage = QStringLiteral("lock-redaction");
        controller.lockProfile();
        require(controller.locked());
        require(controller.communityTitleText().isEmpty());
        require(controller.rooms().isEmpty());
        require(controller.timeline().isEmpty());
        require(controller.searchResults().isEmpty());
        require(controller.composerAttachments().isEmpty());
        require(!controller.attachmentPresent());
        require(controller.contributions().isEmpty());
        application.processEvents();
        waitForIdle(controller, application);
        selfTestStage = QStringLiteral("qml-redacted-tree");
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        application.processEvents();
        require(controller.locked());
        require(controller.sessionAvailable());
        require(controller.notice() ==
                QStringLiteral(
                    "Synthetic profile locked; projected content removed."));

        selfTestStage = QStringLiteral("post-lock-profile-locked");
        controller.loadFirstPage();
        waitForIdle(controller, application);
        require(controller.notice() ==
                QStringLiteral("The synthetic profile is locked."));
        require(controller.locked());
        require(controller.sessionAvailable());
        require(controller.communityTitleText().isEmpty());
        require(!controller.roomSelected());
        require(controller.rooms().isEmpty());
        require(controller.timeline().isEmpty());
        require(controller.searchResults().isEmpty());
        require(controller.composerAttachments().isEmpty());
        require(!controller.attachmentPresent());
        require(controller.contributions().isEmpty());
        selfTestStage = QStringLiteral("post-lock-attachment-profile-locked");
        controller.refreshAttachment();
        waitForIdle(controller, application);
        require(controller.notice() ==
                QStringLiteral("The synthetic profile is locked."));
        require(!controller.attachmentPresent());
        selfTestStage = QStringLiteral("post-lock-composer-profile-locked");
        controller.previewEmptyStatusComposer();
        waitForIdle(controller, application);
        require(controller.notice() ==
                QStringLiteral("The synthetic profile is locked."));
        require(controller.composerAttachments().isEmpty());
        require(unlockedLoader->property("item").value<QObject *>() == nullptr);
        const auto *quickWindow = qobject_cast<QQuickWindow *>(root);
        require(quickWindow != nullptr);
        require(countVisualObjects(quickWindow->contentItem(),
                                   QStringLiteral("roomDelegate")) == 0);
        require(countVisualObjects(quickWindow->contentItem(),
                                   QStringLiteral("timelineDelegate")) == 0);
        require(countVisualObjects(quickWindow->contentItem(),
                                   QStringLiteral("searchDelegate")) == 0);
        require(countVisualObjects(
                    quickWindow->contentItem(),
                    QStringLiteral("composerAttachmentDelegate")) == 0);
        require(countVisualObjects(quickWindow->contentItem(),
                                   QStringLiteral("contributionDelegate")) ==
                0);

        selfTestStage = QStringLiteral("reunlock-clears-selection");
        controller.unlockProfile();
        waitForIdle(controller, application);
        require(!controller.locked());
        require(!controller.roomSelected());
        require(controller.rooms().size() == Wobbegong::roomTitles().size());
        require(controller.rooms()
                    .at(0)
                    .toMap()
                    .value(QStringLiteral("unreadCount"))
                    .toULongLong() == 0);
        require(controller.timeline().size() ==
                Wobbegong::timelineKinds().size());
        require(unlockedLoader->property("item").value<QObject *>() != nullptr);

        selfTestStage = QStringLiteral("reunlock-requires-reselection");
        controller.loadFirstPage();
        waitForIdle(controller, application);
        require(controller.notice() ==
                QStringLiteral("Select one closed synthetic room first."));
        require(!controller.roomSelected());
        require(controller.timeline().size() ==
                Wobbegong::timelineKinds().size());
        require(countVisualObjects(quickWindow->contentItem(),
                                   QStringLiteral("timelineDelegate")) ==
                Wobbegong::timelineKinds().size());

        selfTestStage = QStringLiteral("reunlock-composer-requires-selection");
        controller.previewEmptyStatusComposer();
        waitForIdle(controller, application);
        require(controller.notice() ==
                QStringLiteral("Select one closed synthetic room first."));
        require(controller.composerAttachments().isEmpty());

        selfTestStage = QStringLiteral("room-switch-clears-attachment");
        controller.selectRoom(QStringLiteral("synthetic-accessibility"));
        waitForIdle(controller, application);
        require(controller.roomSelected());
        require(!controller.attachmentPresent());
        controller.refreshAttachment();
        waitForIdle(controller, application);
        require(controller.notice() ==
                QStringLiteral("Start one closed synthetic attachment "
                               "request first."));
        require(controller.sessionAvailable());

        selfTestStage = QStringLiteral("empty-status-composer");
        controller.previewEmptyStatusComposer();
        waitForIdle(controller, application);
        require(controller.composerTemplate() ==
                QStringLiteral("status-check"));
        require(controller.composerAttachments().isEmpty());
      }
      QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
      application.processEvents();
      selfTestStage = QStringLiteral("qml-warning-free");
      require(diagnosticCapture.clean());
      QTextStream(stdout) << "{\"candidate\":\"qt6-qml-stdio-pre-probe\","
                             "\"moratoria\":\"both\",\"passed\":true,"
                             "\"protocol\":\"stdio-v3\","
                             "\"platform_supported\":false}\n";
      return 0;
    }

    Controller controller(parser.value(coreHostOption));
    controller.initializeStatus();
    QQmlApplicationEngine engine;
    if (!loadEmbeddedQml(engine, controller)) {
      return 1;
    }
    return application.exec();
  } catch (const ClientError &error) {
    QTextStream(stderr) << error.safeMessage() << '\n';
    return 1;
  } catch (const std::exception &) {
    QTextStream(stderr) << "The Qt Linux spike failed safely.\n";
    return 1;
  }
}
