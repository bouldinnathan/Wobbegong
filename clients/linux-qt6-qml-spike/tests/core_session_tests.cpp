#include "core_session.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QTextStream>

#include <functional>
#include <memory>
#include <stdexcept>

#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

using Wobbegong::ClientError;
using Wobbegong::CoreSession;

int failures = 0;

void check(const bool condition, const char *label) {
  if (!condition) {
    QTextStream(stderr) << "FAIL: " << label << '\n';
    ++failures;
  }
}

void expectTerminal(const QString &hostPath, const QString &expectedCode,
                    const std::function<void(CoreSession &)> &action,
                    const char *label) {
  QElapsedTimer timer;
  timer.start();
  std::unique_ptr<CoreSession> session;
  try {
    session = std::make_unique<CoreSession>(hostPath, 50);
    check(session->processGroupId() > 1, label);
    action(*session);
    check(false, label);
  } catch (const ClientError &error) {
    check(session != nullptr && error.code() == expectedCode &&
              error.terminal(),
          label);
  } catch (const std::exception &) {
    check(false, label);
  }
  if (session != nullptr) {
    check(session->closed(), label);
    session->close();
    check(!session->processGroupAlive(), label);
  }
  check(timer.elapsed() < 1'500, label);
}

void expectNonterminal(const QString &hostPath, const QString &expectedCode,
                       const std::function<void(CoreSession &)> &action,
                       const char *label) {
  std::unique_ptr<CoreSession> session;
  try {
    session = std::make_unique<CoreSession>(hostPath, 250);
    action(*session);
    check(false, label);
  } catch (const ClientError &error) {
    check(session != nullptr && error.code() == expectedCode &&
              !error.terminal() && !session->closed(),
          label);
  } catch (const std::exception &) {
    check(false, label);
  }
  if (session != nullptr) {
    session->close();
    check(session->closed() && !session->processGroupAlive(), label);
  }
}

void prepareUnlocked(CoreSession &session) {
  try {
    check(session.serviceStatus().isExactExperimentalStatus(),
          "prepare exact unlocked hostile state");
    const auto created = session.createProfile();
    check(created.profile.locked() &&
              created.profile.approval == QStringLiteral("pending"),
          "prepare exact unlocked hostile state");
    const auto approved = session.approveSecondDevice();
    check(approved.profile.locked() &&
              approved.profile.approval == QStringLiteral("approved"),
          "prepare exact unlocked hostile state");
    const auto unlocked = session.unlockProfile();
    check(!unlocked.profile.locked() && unlocked.containsProjectedContent(),
          "prepare exact unlocked hostile state");
  } catch (const std::exception &) {
    check(false, "prepare exact unlocked hostile state without exception");
    throw std::runtime_error("hostile-state prelude failed");
  }
}

} // namespace

int main(int argc, char *argv[]) {
  QCoreApplication application(argc, argv);
  check(::prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0,
        "enable test-only descendant reaping");
  const QString hostPath =
      QFileInfo(QDir(QCoreApplication::applicationDirPath())
                    .absoluteFilePath(QStringLiteral(
                        "../fake-host-v3/"
                        "wobbegong-linux-qt6-fake-core-host-v3")))
          .canonicalFilePath();
  check(!hostPath.isEmpty() && QFileInfo(hostPath).isExecutable(),
        "locate canonical fake host");

  const int source = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
  const int inheritedSentinel =
      source >= 0 ? ::fcntl(source, F_DUPFD, 200) : -1;
  check(source >= 0 && inheritedSentinel >= 200,
        "create inherited descriptor sentinel");
  if (source >= 0) {
    static_cast<void>(::close(source));
  }

  QElapsedTimer normalTimer;
  normalTimer.start();
  try {
    CoreSession session(hostPath, 250);
    check(session.hostImageSha256().size() == 64,
          "sealed image has SHA-256 diagnostic");
    check(session.processGroupId() > 1 && session.processGroupAlive(),
          "fake host starts in owned process group");
    check(session.serviceStatus().isExactExperimentalStatus(),
          "exact boundary contract and status response");
    session.close();
    check(session.closed() && !session.processGroupAlive(),
          "normal shutdown clears process group");
  } catch (const std::exception &) {
    check(false, "exact boundary contract and status response");
  }
  check(normalTimer.elapsed() < 1'500, "normal shutdown is bounded");
  if (inheritedSentinel >= 0) {
    static_cast<void>(::close(inheritedSentinel));
  }

  expectNonterminal(
      hostPath, QStringLiteral("ProfileLocked"),
      [](CoreSession &session) {
        static_cast<void>(
            session.selectRoom(QStringLiteral("synthetic-accessibility")));
      },
      "preserve modeled locked room-selection error");
  expectNonterminal(
      hostPath, QStringLiteral("ProfileLocked"),
      [](CoreSession &session) { static_cast<void>(session.markRoomRead()); },
      "preserve modeled locked mark-read error");

  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        static_cast<void>(
            session.selectRoom(QStringLiteral("synthetic-diagnostics")));
      },
      "reject room-selection success before profile unlock");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(
            session.selectRoom(QStringLiteral("synthetic-general")));
      },
      "reject selected-room projection drift");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(session.timelinePage(0, 1));
      },
      "reject page success before room selection");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(session.searchRoom(QStringLiteral("status"), 1));
      },
      "reject search success before room selection");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(session.composerPreview(
            QStringLiteral("accessibility-check"),
            {QStringLiteral("synthetic-image-metadata"),
             QStringLiteral("synthetic-document-metadata")}));
      },
      "reject composer success before room selection");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(
            session.startAttachment(QStringLiteral("synthetic-image-metadata"),
                                    QStringLiteral("succeed")));
      },
      "reject attachment start success before room selection");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(session.getAttachment());
      },
      "reject attachment success before current request");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(
            session.selectRoom(QStringLiteral("synthetic-diagnostics")));
        static_cast<void>(
            session.startAttachment(QStringLiteral("synthetic-image-metadata"),
                                    QStringLiteral("succeed")));
        static_cast<void>(session.startAttachment(
            QStringLiteral("synthetic-document-metadata"),
            QStringLiteral("retryable-failure")));
      },
      "reject capacity response that bypasses pending-request precedence");
  expectNonterminal(
      hostPath, QStringLiteral("CapacityExceeded"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(
            session.selectRoom(QStringLiteral("synthetic-diagnostics")));
        static_cast<void>(
            session.startAttachment(QStringLiteral("synthetic-image-metadata"),
                                    QStringLiteral("succeed")));
        static_cast<void>(session.retryAttachment());
      },
      "accept retry capacity precedence with a retained pending request");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(
            session.selectRoom(QStringLiteral("synthetic-diagnostics")));
        static_cast<void>(
            session.startAttachment(QStringLiteral("synthetic-image-metadata"),
                                    QStringLiteral("succeed")));
        static_cast<void>(session.startAttachment(
            QStringLiteral("synthetic-document-metadata"),
            QStringLiteral("succeed")));
      },
      "reject successful second start while a request is pending");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(
            session.selectRoom(QStringLiteral("synthetic-diagnostics")));
        try {
          static_cast<void>(session.startAttachment(
              QStringLiteral("synthetic-document-metadata"),
              QStringLiteral("succeed")));
          check(false, "observe modeled start capacity exhaustion");
        } catch (const ClientError &error) {
          check(error.code() == QStringLiteral("CapacityExceeded") &&
                    !error.terminal() && !session.closed(),
                "observe modeled start capacity exhaustion");
        }
        static_cast<void>(
            session.startAttachment(QStringLiteral("synthetic-image-metadata"),
                                    QStringLiteral("succeed")));
      },
      "reject allocation success after sticky start capacity exhaustion");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(
            session.selectRoom(QStringLiteral("synthetic-diagnostics")));
        static_cast<void>(session.retryAttachment());
      },
      "reject retry capacity response without a retained request");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(session.retryAttachment());
      },
      "reject retry capacity response without room selection");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        prepareUnlocked(session);
        static_cast<void>(
            session.selectRoom(QStringLiteral("synthetic-diagnostics")));
        static_cast<void>(session.startAttachment(
            QStringLiteral("synthetic-document-metadata"),
            QStringLiteral("retryable-failure")));
        for (int step = 0; step < 4; ++step) {
          static_cast<void>(session.advanceAttachment());
        }
        try {
          static_cast<void>(session.retryAttachment());
          check(false, "observe modeled retry capacity exhaustion");
        } catch (const ClientError &error) {
          check(error.code() == QStringLiteral("CapacityExceeded") &&
                    !error.terminal() && !session.closed(),
                "observe modeled retry capacity exhaustion");
        }
        static_cast<void>(session.retryAttachment());
      },
      "reject allocation success after sticky retry capacity exhaustion");

  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) { static_cast<void>(session.createProfile()); },
      "reject zero-length response");
  expectTerminal(
      hostPath, QStringLiteral("CoreUnavailable"),
      [](CoreSession &session) {
        static_cast<void>(session.approveSecondDevice());
      },
      "reject fragmented response ending at EOF");
  expectTerminal(
      hostPath, QStringLiteral("CoreTimeout"),
      [](CoreSession &session) { static_cast<void>(session.unlockProfile()); },
      "bound response timeout and forced shutdown");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        static_cast<void>(session.lockProfile());
        static_cast<void>(session.serviceStatus());
      },
      "reject trailing response bytes");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        session.verifyContributionDisabled(QStringLiteral("storage"));
      },
      "reject oversized response length");
  expectTerminal(
      hostPath, QStringLiteral("ProtocolViolation"),
      [](CoreSession &session) {
        session.verifyContributionDisabled(QStringLiteral("compute"));
      },
      "reject EOF before response header");
  try {
    CoreSession session(hostPath, 50);
    bool rejected = false;
    try {
      session.verifyContributionDisabled(QStringLiteral("bandwidth"));
    } catch (const ClientError &error) {
      rejected = error.code() == QStringLiteral("ProtocolViolation") &&
                 error.terminal();
    }
    check(rejected && session.closed(),
          "reject host after leader exits with descendant");
    check(session.processGroupAlive(),
          "leader-only cleanup does not claim descendant containment");
    int descendantStatus = 0;
    const pid_t reaped = ::waitpid(-1, &descendantStatus, 0);
    check(reaped > 1 && WIFEXITED(descendantStatus),
          "test reaps deliberately uncontained descendant");
    check(!session.processGroupAlive(),
          "uncontained test descendant eventually exits");
  } catch (const std::exception &) {
    check(false, "leader-only descendant noncontainment regression");
  }

  if (failures == 0) {
    QTextStream(stdout)
        << "Qt CoreSession hostile-host regression tests passed.\n";
  }
  return failures == 0 ? 0 : 1;
}
