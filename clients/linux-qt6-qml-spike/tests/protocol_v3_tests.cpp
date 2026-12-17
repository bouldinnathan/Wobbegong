#include "protocol_v3.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QTextStream>

#include <functional>

namespace {

using Wobbegong::AttachmentStateKindV3;
using Wobbegong::ClientError;
using Wobbegong::JsonValue;

int failures = 0;

void check(const bool condition, const char *label) {
  if (!condition) {
    QTextStream(stderr) << "FAIL: " << label << '\n';
    ++failures;
  }
}

void expectProtocolViolation(const std::function<void()> &action,
                             const char *label) {
  try {
    action();
    check(false, label);
  } catch (const ClientError &error) {
    check(error.code() == QStringLiteral("ProtocolViolation") &&
              error.terminal(),
          label);
  } catch (const std::exception &) {
    check(false, label);
  }
}

void runSuite(const std::function<void()> &action, const char *label) {
  try {
    action();
  } catch (const ClientError &error) {
    QTextStream(stderr) << "FAIL: uncaught " << label << ": " << error.code()
                        << '\n';
    ++failures;
  } catch (const std::exception &) {
    QTextStream(stderr) << "FAIL: uncaught " << label << '\n';
    ++failures;
  }
}

QByteArray envelope(const QByteArray &result, const quint64 requestId = 1) {
  return QByteArrayLiteral(
             "{\"ok\":true,\"protocol\":"
             "\"org.wobbegong.client-core-stdio/v3\",\"request_id\":") +
         QByteArray::number(requestId) + QByteArrayLiteral(",\"result\":") +
         result + QByteArrayLiteral(",\"version\":{\"major\":3,\"minor\":0}}");
}

QByteArray attachment(const QByteArray &kind, const QByteArray &state) {
  if (kind == QByteArrayLiteral("synthetic-image-metadata")) {
    return QByteArrayLiteral("{\"declared_size_bytes\":32768,\"display_name\":"
                             "\"synthetic-image-metadata.bin\",\"kind\":\"") +
           kind + QByteArrayLiteral("\",\"media_type\":\"image\",\"state\":") +
           state + QByteArrayLiteral("}");
  }
  return QByteArrayLiteral("{\"declared_size_bytes\":65536,\"display_name\":"
                           "\"synthetic-document-metadata.bin\",\"kind\":\"") +
         kind + QByteArrayLiteral("\",\"media_type\":\"document\",\"state\":") +
         state + QByteArrayLiteral("}");
}

QByteArray attachmentResult(const QByteArray &kind, const QByteArray &state) {
  return QByteArrayLiteral("{\"attachment\":") + attachment(kind, state) +
         QByteArrayLiteral("}");
}

JsonValue decodedResult(const QByteArray &result, const QString &operation) {
  return Wobbegong::decodeV3Response(envelope(result), 1, operation).result;
}

void encoderTests() {
  check(Wobbegong::encodeV3Request(1, QStringLiteral("get_status")) ==
            QByteArrayLiteral(
                "{\"arguments\":{},\"operation\":\"get_status\","
                "\"protocol\":\"org.wobbegong.client-core-stdio/v3\","
                "\"request_id\":1,\"version\":{\"major\":3,\"minor\":0}}"),
        "encode canonical v3 status");
  check(Wobbegong::encodeV3ComposerPreviewRequest(
            2, QStringLiteral("accessibility-check"),
            {QStringLiteral("synthetic-image-metadata"),
             QStringLiteral("synthetic-document-metadata")}) ==
            QByteArrayLiteral(
                "{\"arguments\":{\"attachments\":["
                "\"synthetic-image-metadata\","
                "\"synthetic-document-metadata\"],"
                "\"template\":\"accessibility-check\"},"
                "\"operation\":\"composer_preview\","
                "\"protocol\":\"org.wobbegong.client-core-stdio/v3\","
                "\"request_id\":2,\"version\":{\"major\":3,\"minor\":0}}"),
        "encode fixed composer preview");
  check(Wobbegong::encodeV3StartAttachmentRequest(
            3, QStringLiteral("synthetic-document-metadata"),
            QStringLiteral("retryable-failure")) ==
            QByteArrayLiteral(
                "{\"arguments\":{\"attachment\":"
                "\"synthetic-document-metadata\","
                "\"completion\":\"retryable-failure\"},"
                "\"operation\":\"start_attachment\","
                "\"protocol\":\"org.wobbegong.client-core-stdio/v3\","
                "\"request_id\":3,\"version\":{\"major\":3,\"minor\":0}}"),
        "encode fixed retry attachment");
  check(Wobbegong::encodeV3Request(4, QStringLiteral("advance_attachment")) ==
            QByteArrayLiteral(
                "{\"arguments\":{},\"operation\":\"advance_attachment\","
                "\"protocol\":\"org.wobbegong.client-core-stdio/v3\","
                "\"request_id\":4,\"version\":{\"major\":3,\"minor\":0}}"),
        "encode no-argument attachment transition");

  const QVector<std::function<void()>> invalid{
      [] {
        static_cast<void>(Wobbegong::encodeV3ComposerPreviewRequest(
            1, QStringLiteral("caller text"), {}));
      },
      [] {
        static_cast<void>(Wobbegong::encodeV3ComposerPreviewRequest(
            1, QStringLiteral("status-check"),
            {QStringLiteral("/tmp/private")}));
      },
      [] {
        static_cast<void>(Wobbegong::encodeV3ComposerPreviewRequest(
            1, QStringLiteral("status-check"),
            QVector<QString>(5, QStringLiteral("synthetic-image-metadata"))));
      },
      [] {
        static_cast<void>(Wobbegong::encodeV3StartAttachmentRequest(
            1, QStringLiteral("synthetic-image-metadata"),
            QStringLiteral("run-work")));
      },
      [] {
        static_cast<void>(Wobbegong::encodeV3Request(
            1, QStringLiteral("get_attachment"), QStringLiteral("request-id")));
      },
  };
  for (const auto &action : invalid) {
    expectProtocolViolation(action, "reject open v3 composer/attachment input");
  }
}

void composerTests() {
  const QByteArray image = QByteArrayLiteral("synthetic-image-metadata");
  const QByteArray document = QByteArrayLiteral("synthetic-document-metadata");
  const QByteArray result =
      QByteArrayLiteral("{\"composer\":{\"attachments\":[") +
      attachment(image, QByteArrayLiteral("{\"status\":\"queued\"}")) + ',' +
      attachment(document, QByteArrayLiteral("{\"status\":\"queued\"}")) +
      QByteArrayLiteral("],\"room\":\"synthetic-general\","
                        "\"template\":\"accessibility-check\"}}");
  const auto composer = Wobbegong::decodeV3ComposerResult(
      decodedResult(result, QStringLiteral("composer_preview")),
      QStringLiteral("synthetic-general"),
      QStringLiteral("accessibility-check"),
      {QStringLiteral("synthetic-image-metadata"),
       QStringLiteral("synthetic-document-metadata")});
  check(composer.attachments.size() == 2 &&
            composer.attachments.constFirst().state.kind ==
                AttachmentStateKindV3::Queued,
        "decode exact fixed composer");

  QByteArray withPath = result;
  withPath.replace(
      "\"state\":{\"status\":\"queued\"}",
      "\"path\":\"/tmp/private\",\"state\":{\"status\":\"queued\"}");
  expectProtocolViolation(
      [withPath] {
        static_cast<void>(Wobbegong::decodeV3ComposerResult(
            decodedResult(withPath, QStringLiteral("composer_preview")),
            QStringLiteral("synthetic-general"),
            QStringLiteral("accessibility-check"),
            {QStringLiteral("synthetic-image-metadata"),
             QStringLiteral("synthetic-document-metadata")}));
      },
      "reject path added to composer metadata");

  QByteArray wrongOrder = result;
  wrongOrder.replace("synthetic-image-metadata.bin",
                     "synthetic-document-metadata.bin");
  expectProtocolViolation(
      [wrongOrder] {
        static_cast<void>(Wobbegong::decodeV3ComposerResult(
            decodedResult(wrongOrder, QStringLiteral("composer_preview")),
            QStringLiteral("synthetic-general"),
            QStringLiteral("accessibility-check"),
            {QStringLiteral("synthetic-image-metadata"),
             QStringLiteral("synthetic-document-metadata")}));
      },
      "reject composer metadata drift");
}

void attachmentStateTests() {
  const QByteArray kind = QByteArrayLiteral("synthetic-document-metadata");
  struct Case final {
    QByteArray state;
    AttachmentStateKindV3 expected;
    quint64 progress;
  };
  const QVector<Case> cases{
      {QByteArrayLiteral("{\"status\":\"queued\"}"),
       AttachmentStateKindV3::Queued, 0},
      {QByteArrayLiteral(
           "{\"progress_basis_points\":2500,\"status\":\"in-progress\"}"),
       AttachmentStateKindV3::InProgress, 2'500},
      {QByteArrayLiteral(
           "{\"progress_basis_points\":5000,\"status\":\"in-progress\"}"),
       AttachmentStateKindV3::InProgress, 5'000},
      {QByteArrayLiteral(
           "{\"progress_basis_points\":7500,\"status\":\"in-progress\"}"),
       AttachmentStateKindV3::InProgress, 7'500},
      {QByteArrayLiteral("{\"status\":\"ready\"}"),
       AttachmentStateKindV3::Ready, 10'000},
      {QByteArrayLiteral("{\"reason\":\"user\",\"status\":\"cancelled\"}"),
       AttachmentStateKindV3::Cancelled, 0},
      {QByteArrayLiteral("{\"code\":\"synthetic-transient\",\"retryable\":true,"
                         "\"status\":\"failed\"}"),
       AttachmentStateKindV3::Failed, 0},
  };
  for (const Case &test : cases) {
    const auto decoded = Wobbegong::decodeV3AttachmentResult(
        decodedResult(attachmentResult(kind, test.state),
                      QStringLiteral("get_attachment")),
        QStringLiteral("synthetic-document-metadata"));
    check(decoded.state.kind == test.expected &&
              decoded.state.progressBasisPoints == test.progress,
          "decode exact attachment state");
  }

  const QVector<QByteArray> invalidStates{
      QByteArrayLiteral(
          "{\"progress_basis_points\":1,\"status\":\"in-progress\"}"),
      QByteArrayLiteral(
          "{\"progress_basis_points\":10000,\"status\":\"ready\"}"),
      QByteArrayLiteral("{\"reason\":\"timeout\",\"status\":\"cancelled\"}"),
      QByteArrayLiteral(
          "{\"code\":\"filesystem\",\"retryable\":true,\"status\":\"failed\"}"),
  };
  for (const QByteArray &state : invalidStates) {
    expectProtocolViolation(
        [kind, state] {
          static_cast<void>(Wobbegong::decodeV3AttachmentResult(
              decodedResult(attachmentResult(kind, state),
                            QStringLiteral("get_attachment")),
              QStringLiteral("synthetic-document-metadata")));
        },
        "reject noncanonical attachment state");
  }
}

void envelopeAndErrorTests() {
  QByteArray v2 = envelope(QByteArrayLiteral("{}"));
  v2.replace("stdio/v3", "stdio/v2");
  expectProtocolViolation(
      [v2] {
        static_cast<void>(
            Wobbegong::decodeV3Response(v2, 1, QStringLiteral("get_status")));
      },
      "reject v2 response at isolated v3 boundary");

  const QByteArray required = QByteArrayLiteral(
      "{\"error\":{\"code\":\"AttachmentRequestRequired\"},"
      "\"ok\":false,\"protocol\":"
      "\"org.wobbegong.client-core-stdio/v3\",\"request_id\":1,"
      "\"version\":{\"major\":3,\"minor\":0}}");
  try {
    static_cast<void>(Wobbegong::decodeV3Response(
        required, 1, QStringLiteral("get_attachment")));
    check(false, "decode exact attachment-required denial");
  } catch (const ClientError &error) {
    check(error.code() == QStringLiteral("AttachmentRequestRequired") &&
              !error.terminal(),
          "decode exact attachment-required denial");
  }
  expectProtocolViolation(
      [required] {
        static_cast<void>(Wobbegong::decodeV3Response(
            required, 1, QStringLiteral("get_status")));
      },
      "reject attachment error on wrong operation");
}

} // namespace

int main(int argc, char *argv[]) {
  QCoreApplication application(argc, argv);
  runSuite(encoderTests, "v3 encoder suite");
  runSuite(composerTests, "v3 composer suite");
  runSuite(attachmentStateTests, "v3 attachment-state suite");
  runSuite(envelopeAndErrorTests, "v3 envelope/error suite");
  if (failures == 0) {
    QTextStream(stdout)
        << "{\"passed\":true,\"suite\":\"qt6-strict-protocol-v3\"}\n";
  }
  return failures == 0 ? 0 : 1;
}
