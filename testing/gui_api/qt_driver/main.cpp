#include "controller.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QLibraryInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQmlProperty>
#include <QQuickItem>
#include <QQuickWindow>
#include <QSocketNotifier>
#include <QTimer>
#include <QUrl>

#include <algorithm>
#include <cstdio>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

namespace {
using Wobbegong::Controller;
constexpr qsizetype kMaxLine = 256;
constexpr qsizetype kMaxNodes = 2048;
constexpr qsizetype kMaxControls = 256;

struct Handle {
  QString id;
  QPointer<QObject> object;
  bool select = false;
};

class Driver final : public QObject {
public:
  Driver(Controller &controller, QQmlApplicationEngine &engine,
         bool attachmentObservations, QObject *parent = nullptr)
      : QObject(parent), m_controller(controller), m_engine(engine),
        m_attachmentObservations(attachmentObservations) {}

  void input(const QByteArray &bytes) {
    if (!m_ready) { fail("Unavailable"); return; }
    if (m_pending) { fail("Protocol"); return; }
    if (m_closed || bytes.size() > kMaxLine || bytes.contains('\n') ||
        bytes.contains('\r') || bytes.isEmpty() ||
        std::any_of(bytes.cbegin(), bytes.cend(), [](const char c) {
          const unsigned char u = static_cast<unsigned char>(c);
          return u > 0x7f || u == 0 || (u < 0x20 && u != ' ');
        })) {
      fail("Protocol");
      return;
    }
    const QList<QByteArray> words = bytes.split(' ');
    if (words.first() == "inspect" && words.size() == 1) {
      inspect();
    } else if (words.first() == "close" && words.size() == 1) {
      reply(QJsonObject{{"ok", true}, {"result", QJsonObject{{"closed", true}}}});
      m_closed = true;
      QCoreApplication::quit();
    } else if (words.first() == "click" && words.size() == 2) {
      click(QString::fromLatin1(words.at(1)));
    } else if (words.first() == "choose" && words.size() == 3) {
      choose(QString::fromLatin1(words.at(1)), QString::fromLatin1(words.at(2)));
    } else {
      fail("Protocol");
    }
  }

private:
  static QString labelBounded(const QString &value) {
    QString out;
    for (const QChar c : value) {
      if ((out + c).toUtf8().size() > 96) break;
      out += c;
    }
    return out;
  }

  void reply(const QJsonObject &object) {
    QByteArray bytes = QJsonDocument(object).toJson(QJsonDocument::Compact) + '\n';
    if (bytes.size() > 65536) {
      bytes = "{\"ok\":false,\"error\":\"Limit\"}\n";
      m_closed = true;
      QCoreApplication::quit();
    }
    QFile output;
    if (!output.open(stdout, QIODevice::WriteOnly)) return;
    output.write(bytes);
    output.flush();
  }
  void fail(const char *code) {
    if (m_closed) return;
    reply(QJsonObject{{"ok", false}, {"error", code}});
    const QByteArray reason(code);
    if (reason == "StaleTarget" || reason == "Disabled" || reason == "Unsupported") return;
    m_closed = true;
    QCoreApplication::quit();
  }

  void inspect() {
    if (m_generation == 2147483647ULL) { fail("Limit"); return; }
    ++m_generation;
    m_handles.clear();
    QJsonArray controls;
    qsizetype nodes = 0;
    const auto roots = m_engine.rootObjects();
    QVector<QQuickItem *> stack;
    for (QObject *root : roots) {
      if (auto *window = qobject_cast<QQuickWindow *>(root)) stack.push_back(window->contentItem());
      else if (auto *item = qobject_cast<QQuickItem *>(root)) stack.push_back(item);
    }
    while (!stack.isEmpty()) {
      QQuickItem *item = stack.takeLast();
      if (++nodes > kMaxNodes) { fail("Limit"); return; }
      const int clicked = item->metaObject()->indexOfSignal("clicked()");
      const bool isSelect = item->objectName() == QStringLiteral("searchTerm");
      if (clicked >= 0 || isSelect) {
        if (m_handles.size() >= kMaxControls) { fail("Limit"); return; }
        const QString id = QStringLiteral("control-%1-%2").arg(m_generation).arg(m_handles.size());
        Handle handle{id, item, isSelect};
        m_handles.push_back(handle);
        QString label = QQmlProperty::read(item, QStringLiteral("Accessible.name"), qmlContext(item)).toString();
        if (label.isEmpty()) label = item->property("text").toString();
        QJsonObject control{{"id", id}, {"kind", isSelect ? "select" : "button"},
                            {"label", labelBounded(label)},
                            {"enabled", item->isEnabled() && item->isVisible()}};
        if (isSelect) control.insert("options", QJsonArray{"status", "attachment", "retry"});
        controls.append(control);
      }
      for (QQuickItem *child : item->childItems()) {
        if (nodes + stack.size() >= kMaxNodes) { fail("Limit"); return; }
        stack.push_back(child);
      }
    }
    QJsonObject view{{"busy", m_controller.busy()}, {"locked", m_controller.locked()},
                     {"room_count", m_controller.rooms().size()},
                     {"timeline_count", m_controller.timeline().size()},
                     {"search_count", m_controller.searchResults().size()}};
    if (m_attachmentObservations) {
      if (m_controller.locked() && (!m_controller.rooms().isEmpty() ||
          !m_controller.timeline().isEmpty() || !m_controller.searchResults().isEmpty())) {
        fail("DriverFailure");
        return;
      }
      QJsonObject attachment{{"status", "absent"}};
      if (m_controller.attachmentPresent()) {
        if (m_controller.locked() || !m_controller.roomSelected()) {
          fail("DriverFailure");
          return;
        }
        const QString status = m_controller.attachmentStatus();
        attachment.insert("status", status);
        if (status == QStringLiteral("in-progress")) {
          const qulonglong progress = m_controller.attachmentProgressBasisPoints();
          if (progress != 2500 && progress != 5000 && progress != 7500) {
            fail("DriverFailure");
            return;
          }
          attachment.insert("progress_basis_points", static_cast<qint64>(progress));
        } else if (status == QStringLiteral("failed")) {
          const QString failure = m_controller.attachmentFailureCode();
          if (failure != QStringLiteral("synthetic-transient") &&
              failure != QStringLiteral("deadline-expired")) {
            fail("DriverFailure");
            return;
          }
          attachment.insert("failure_code", failure);
          attachment.insert("retryable", m_controller.attachmentRetryable());
        } else if (status != QStringLiteral("queued") &&
                   status != QStringLiteral("ready") &&
                   status != QStringLiteral("cancelled")) {
          fail("DriverFailure");
          return;
        }
      }
      view.insert("attachment", attachment);
    }
    const QJsonObject result{{"backend", "qt"}, {"mode", "synthetic"},
             {"generation", static_cast<qint64>(m_generation)}, {"controls", controls}, {"view", view}};
    const QByteArray encoded = QJsonDocument(result).toJson(QJsonDocument::Compact);
    if (encoded.size() > 65536) { fail("Limit"); return; }
    reply({{"ok", true}, {"result", result}});
  }

  Handle *find(const QString &id) {
    for (Handle &handle : m_handles) if (handle.id == id) return &handle;
    return nullptr;
  }
  void click(const QString &id) {
    Handle *handle = find(id);
    if (handle == nullptr || handle->select || handle->object.isNull() || !belongsToRoot(handle->object)) { fail("StaleTarget"); return; }
    auto *item = qobject_cast<QQuickItem *>(handle->object.data());
    if (item == nullptr || !item->isVisible() || !item->isEnabled()) { fail("Disabled"); return; }
    QPointer<QObject> target = handle->object;
    m_handles.clear();
    if (!QMetaObject::invokeMethod(target, "clicked", Qt::DirectConnection)) { fail("Unsupported"); return; }
    m_pending = true;
    m_deadline.start();
    m_poll.start(10, this);
  }
  void choose(const QString &id, const QString &value) {
    Handle *handle = find(id);
    if (handle == nullptr || !handle->select || handle->object.isNull() || !belongsToRoot(handle->object)) { fail("StaleTarget"); return; }
    if (value != "status" && value != "attachment" && value != "retry") { fail("Unsupported"); return; }
    auto *item = qobject_cast<QQuickItem *>(handle->object.data());
    if (item == nullptr || !item->isVisible() || !item->isEnabled()) { fail("Disabled"); return; }
    handle->object->setProperty("currentIndex", value == "status" ? 0 : value == "attachment" ? 1 : 2);
    inspect();
  }

  void timerEvent(QTimerEvent *event) override {
    if (event->timerId() != m_poll.timerId()) { QObject::timerEvent(event); return; }
    if (m_deadline.elapsed() >= 5000) { m_poll.stop(); m_pending = false; fail("Timeout"); return; }
    // Reply after a UI event turn, not after the core operation. This leaves
    // the normal busy-only Cancel button inspectable and actionable.
    if (m_pending) { m_poll.stop(); m_pending = false; inspect(); }
  }

  bool belongsToRoot(QObject *object) const {
    auto *item = qobject_cast<QQuickItem *>(object);
    if (item == nullptr) return false;
    for (QObject *root : m_engine.rootObjects()) {
      auto *window = qobject_cast<QQuickWindow *>(root);
      if (window == nullptr) continue;
      qsizetype depth = 0;
      for (QQuickItem *current = item; current != nullptr; current = current->parentItem()) {
        if (++depth > kMaxNodes) return false;
        if (current == window->contentItem()) return true;
      }
    }
    return false;
  }

public:
  void setReady(bool ready) { m_ready = ready; }
  bool ready() const noexcept { return m_ready; }
  bool closed() const noexcept { return m_closed; }
  void unavailable() { fail("Unavailable"); }
  bool controllerAvailable() const noexcept { return m_controller.sessionAvailable(); }

  Controller &m_controller;
  QQmlApplicationEngine &m_engine;
  const bool m_attachmentObservations;
  QVector<Handle> m_handles;
  QBasicTimer m_poll;
  QElapsedTimer m_deadline;
  quint64 m_generation = 0;
  bool m_pending = false;
  bool m_closed = false;
  bool m_ready = false;
};
}

int runDriver(int argc, char **argv) {
  qputenv("QML_DISABLE_DISK_CACHE", QByteArrayLiteral("1"));
  qputenv("QSG_RHI_DISABLE_DISK_CACHE", QByteArrayLiteral("1"));
  qunsetenv("QML_XHR_ALLOW_FILE_READ");
  qunsetenv("QML_XHR_ALLOW_FILE_WRITE");
  if ((argc != 3 && argc != 5) || QByteArray(argv[1]) != "--core-host") return 2;
  const bool attachmentObservations = argc == 5;
  if (attachmentObservations &&
      (QByteArray(argv[3]) != "--gui-api-version" || QByteArray(argv[4]) != "2")) return 2;
  QGuiApplication app(argc, argv);
  if (!QDir::setCurrent(QStringLiteral("/"))) return 2;
  QCoreApplication::setLibraryPaths({QLibraryInfo::path(QLibraryInfo::PluginsPath)});
  QQmlApplicationEngine engine;
  engine.setImportPathList({QStringLiteral(":/qml"), QLibraryInfo::path(QLibraryInfo::QmlImportsPath)});
  Controller controller(QString::fromLocal8Bit(argv[2]));
  engine.rootContext()->setContextProperty(QStringLiteral("controller"), &controller);
  engine.load(QUrl(QStringLiteral("qrc:/qml/Main.qml")));
  if (engine.rootObjects().size() != 1) return 1;
  Driver driver(controller, engine, attachmentObservations);
  QByteArray inputBuffer;
  const int flags = fcntl(fileno(stdin), F_GETFL, 0);
  if (flags < 0 || fcntl(fileno(stdin), F_SETFL, flags | O_NONBLOCK) < 0) return 1;
  QSocketNotifier notifier(fileno(stdin), QSocketNotifier::Read, &driver);
  notifier.setEnabled(false);
  QTimer startup;
  startup.setSingleShot(true);
  QObject::connect(&startup, &QTimer::timeout, &driver, [&driver] { driver.unavailable(); });
  QObject::connect(&controller, &Controller::operationFinished, &driver,
                   [&driver, &notifier, &startup](qulonglong) {
    if (driver.ready() || driver.closed()) return;
    startup.stop();
    if (!driver.controllerAvailable()) { driver.unavailable(); return; }
    driver.setReady(true);
    notifier.setEnabled(true);
  });
  QObject::connect(&notifier, &QSocketNotifier::activated, &driver,
                   [&driver, &notifier, &inputBuffer] {
    notifier.setEnabled(false);
    char raw[257];
    const ssize_t count = ::read(fileno(stdin), raw, sizeof(raw));
    if (count == 0) { QCoreApplication::quit(); return; }
    if (count < 0 && errno != EAGAIN && errno != EINTR) { driver.input(QByteArray()); return; }
    if (count <= 0) { notifier.setEnabled(true); return; }
    const QByteArray chunk(raw, static_cast<qsizetype>(count));
    inputBuffer += chunk;
    if (inputBuffer.size() > kMaxLine) { driver.input(QByteArray(257, 'x')); return; }
    while (true) {
      const qsizetype newline = inputBuffer.indexOf('\n');
      if (newline < 0) break;
      const QByteArray line = inputBuffer.left(newline);
      inputBuffer.remove(0, newline + 1);
      driver.input(line);
      if (driver.closed()) return;
    }
    notifier.setEnabled(true);
  });
  startup.start(5000);
  controller.initializeStatus();
  return app.exec();
}

int main(int argc, char **argv) {
  qInstallMessageHandler([](QtMsgType, const QMessageLogContext &, const QString &) {});
  try { return runDriver(argc, argv); }
  catch (...) { std::fputs("GUI test driver unavailable.\n", stderr); return 2; }
}
