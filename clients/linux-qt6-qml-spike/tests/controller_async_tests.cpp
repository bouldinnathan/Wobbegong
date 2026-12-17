#include "controller.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFileInfo>
#include <QTextStream>
#include <QThread>
#include <QTimer>

#include <limits>

namespace {

using Wobbegong::ClientError;
using Wobbegong::Controller;

int failures = 0;

void check(const bool condition, const char *label) {
  if (!condition) {
    QTextStream(stderr) << "FAIL: " << label << '\n';
    ++failures;
  }
}

bool waitUntilIdle(Controller &controller, const int maximumMilliseconds) {
  QElapsedTimer timer;
  timer.start();
  while (controller.busy() && timer.elapsed() < maximumMilliseconds) {
    QCoreApplication::processEvents(QEventLoop::AllEvents, 25);
    QThread::msleep(1);
  }
  QCoreApplication::processEvents(QEventLoop::AllEvents, 25);
  return !controller.busy();
}

struct CompletionObservation final {
  int count = 0;
  bool allOnUiThread = true;
};

void observeCompletions(Controller &controller,
                        CompletionObservation &observation) {
  QObject::connect(&controller, &Controller::operationFinished, &controller,
                   [&observation](const qulonglong) {
                     ++observation.count;
                     observation.allOnUiThread =
                         observation.allOnUiThread &&
                         QThread::currentThread() ==
                             QCoreApplication::instance()->thread();
                   });
}

} // namespace

int main(int argc, char *argv[]) {
  QCoreApplication application(argc, argv);
  const QString hostPath =
      QFileInfo(QDir(QCoreApplication::applicationDirPath())
                    .absoluteFilePath(QStringLiteral(
                        "../fake-host-v3/"
                        "wobbegong-linux-qt6-fake-core-host-v3")))
          .canonicalFilePath();
  check(!hostPath.isEmpty() && QFileInfo(hostPath).isExecutable(),
        "locate canonical fake host");

  for (const int invalidTimeout :
       {std::numeric_limits<int>::min(), std::numeric_limits<int>::max()}) {
    QElapsedTimer timer;
    timer.start();
    bool rejected = false;
    try {
      Controller controller(hostPath, invalidTimeout);
    } catch (const ClientError &error) {
      rejected =
          error.code() == QStringLiteral("InvalidTimeout") && error.terminal();
    } catch (const std::exception &) {
    }
    check(rejected && timer.elapsed() < 100,
          "extreme timeout rejected before worker allocation or arithmetic");
  }

  {
    Controller controller(hostPath, 250);
    CompletionObservation observation;
    observeCompletions(controller, observation);
    controller.initializeStatus();
    check(controller.busy(), "status call admitted asynchronously");
    check(waitUntilIdle(controller, 1'500), "status call completes bounded");
    check(observation.count == 1 && observation.allOnUiThread,
          "status result delivered exactly once on UI thread");
    check(controller.sessionAvailable() &&
              controller.notice() ==
                  QStringLiteral("Local-only experimental status verified; "
                                 "Linux remains unsupported."),
          "status result projected on UI thread");
  }

  {
    Controller controller(hostPath, 80);
    CompletionObservation observation;
    observeCompletions(controller, observation);
    bool heartbeat = false;
    QTimer::singleShot(10, &controller, [&heartbeat] { heartbeat = true; });

    QElapsedTimer returnTimer;
    returnTimer.start();
    controller.unlockProfile();
    check(returnTimer.elapsed() < 25 && controller.busy(),
          "stalled call returns to UI immediately");
    controller.createProfile();
    check(controller.busy() &&
              controller.notice() ==
                  QStringLiteral("A local core call is already active; no "
                                 "action was queued."),
          "single-flight rejects a second action without queueing it");
    check(waitUntilIdle(controller, 1'500), "stalled call has bounded timeout");
    check(heartbeat, "UI event loop remains responsive during stalled call");
    check(observation.count == 1 && observation.allOnUiThread,
          "stalled call has one UI-thread terminal result");
    check(controller.locked() && !controller.sessionAvailable(),
          "stalled terminal failure locks and redacts the shell");
    check(controller.notice() ==
              QStringLiteral("The local core call timed out."),
          "stalled call exposes only bounded safe error");
  }

  {
    Controller controller(hostPath, 1'000);
    CompletionObservation observation;
    observeCompletions(controller, observation);
    controller.unlockProfile();
    check(controller.busy(), "cancellable call admitted");
    QCoreApplication::processEvents(QEventLoop::AllEvents, 25);
    controller.cancelPending();
    controller.cancelPending();
    controller.lockProfile();
    controller.cancelPending();
    check(controller.busy() && controller.locked() &&
              !controller.sessionAvailable() && controller.rooms().isEmpty() &&
              controller.timeline().isEmpty() &&
              controller.searchResults().isEmpty() &&
              controller.composerAttachments().isEmpty() &&
              !controller.attachmentPresent() &&
              controller.contributions().isEmpty(),
          "cancellation synchronously locks and redacts before completion");
    check(controller.closeRequestCountForTesting() == 1,
          "repeated cancel and lock post one worker-close path");
    check(waitUntilIdle(controller, 1'500),
          "terminal session cancellation completes bounded");
    check(observation.count == 1 && observation.allOnUiThread,
          "cancelled call has exactly one UI-thread result");
    check(controller.notice() ==
              QStringLiteral("The pending local core call was cancelled; the "
                             "session closed."),
          "cancelled result cannot restore projected state");
  }

  {
    Controller controller(hostPath, 1'000);
    CompletionObservation observation;
    observeCompletions(controller, observation);
    controller.initializeStatus();
    controller.cancelPending();
    controller.cancelPending();
    controller.lockProfile();
    check(controller.closeRequestCountForTesting() == 1 &&
              controller.locked() && !controller.sessionAvailable(),
          "cancel before lazy construction is idempotent and fail closed");
    check(waitUntilIdle(controller, 1'500),
          "regular-file cancel before construction completes best effort");
    check(observation.count == 1 && observation.allOnUiThread,
          "cancel-before-construction exposes one UI outcome");
  }

  {
    QElapsedTimer timer;
    timer.start();
    {
      Controller controller(hostPath, 1'000);
      controller.initializeStatus();
      controller.cancelPending();
    }
    check(timer.elapsed() < 2'500,
          "regular-file first-launch cancellation has bounded destructor wait");
  }

  {
    Controller controller(hostPath, 250);
    CompletionObservation observation;
    observeCompletions(controller, observation);
    controller.initializeStatus();
    // Do not process the UI queue until the worker has had ample time to post
    // its successful result. Cancellation must still win at the projection
    // boundary and the late queued success must not reopen the session.
    QThread::msleep(100);
    check(controller.busy(),
          "worker completion remains pending until the UI thread receives it");
    controller.cancelPending();
    check(controller.locked() && !controller.sessionAvailable(),
          "cancellation rejects a success already queued for UI delivery");
    check(waitUntilIdle(controller, 1'500),
          "late successful worker result is consumed bounded");
    check(observation.count == 1 && observation.allOnUiThread,
          "late successful result has one cancelled UI outcome");
    check(controller.notice() ==
              QStringLiteral("The pending local core call was cancelled; the "
                             "session closed."),
          "late success cannot restore availability or visible state");
  }

  {
    Controller controller(hostPath, 1'000);
    CompletionObservation observation;
    observeCompletions(controller, observation);
    controller.unlockProfile();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 25);
    controller.lockProfile();
    controller.lockProfile();
    controller.cancelPending();
    check(controller.busy() && controller.locked() &&
              !controller.sessionAvailable(),
          "lock during a pending call cancels and redacts immediately");
    check(controller.closeRequestCountForTesting() == 1,
          "repeated pending lock/cancel keeps one close request");
    check(waitUntilIdle(controller, 1'500),
          "lock-triggered cancellation completes bounded");
    check(observation.count == 1 && observation.allOnUiThread,
          "lock-triggered cancellation does not queue a lock request");
  }

  if (failures == 0) {
    QTextStream(stdout)
        << "Qt asynchronous controller regression tests passed.\n";
  }
  return failures == 0 ? 0 : 1;
}
