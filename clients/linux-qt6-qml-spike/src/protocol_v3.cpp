#include "protocol_v3.h"

#include <QMap>
#include <QSet>

#include <algorithm>
#include <initializer_list>

namespace Wobbegong {
namespace {

[[noreturn]] void protocolViolation() {
  throw ClientError(QStringLiteral("ProtocolViolation"),
                    QStringLiteral("The core response was malformed."), true);
}

[[noreturn]] void unrepresentableRequest() {
  throw ClientError(QStringLiteral("ProtocolViolation"),
                    QStringLiteral("The shell request was not representable."),
                    true);
}

[[nodiscard]] const QMap<QString, JsonValue> &
requireObject(const JsonValue &value) {
  if (value.type != JsonValue::Type::Object) {
    protocolViolation();
  }
  return value.object;
}

[[nodiscard]] const QVector<JsonValue> &requireArray(const JsonValue &value) {
  if (value.type != JsonValue::Type::Array) {
    protocolViolation();
  }
  return value.array;
}

[[nodiscard]] const QString &requireString(const JsonValue &value) {
  if (value.type != JsonValue::Type::String) {
    protocolViolation();
  }
  return value.string;
}

[[nodiscard]] std::uint64_t requireInteger(const JsonValue &value) {
  if (value.type != JsonValue::Type::Integer) {
    protocolViolation();
  }
  return value.integer;
}

[[nodiscard]] bool requireBoolean(const JsonValue &value) {
  if (value.type != JsonValue::Type::Boolean) {
    protocolViolation();
  }
  return value.boolean;
}

[[nodiscard]] const JsonValue &required(const QMap<QString, JsonValue> &object,
                                        const QString &key) {
  const auto iterator = object.constFind(key);
  if (iterator == object.cend()) {
    protocolViolation();
  }
  return iterator.value();
}

void requireKeys(const QMap<QString, JsonValue> &object,
                 const std::initializer_list<QString> expected) {
  if (object.size() != static_cast<qsizetype>(expected.size())) {
    protocolViolation();
  }
  for (const QString &key : expected) {
    if (!object.contains(key)) {
      protocolViolation();
    }
  }
}

void requireExactString(const JsonValue &value, const QString &expected) {
  if (requireString(value) != expected) {
    protocolViolation();
  }
}

[[nodiscard]] bool validAttachmentKind(const QString &kind) {
  return attachmentKindSelectorsV3().contains(kind);
}

[[nodiscard]] bool validComposerTemplate(const QString &templateSelector) {
  return composerTemplateSelectorsV3().contains(templateSelector);
}

[[nodiscard]] QByteArray encodeEnvelope(const std::uint64_t requestId,
                                        const QString &operation,
                                        const QByteArray &arguments) {
  if (requestId == 0 || requestId > kMaximumRequestId || operation.isEmpty() ||
      arguments.isEmpty()) {
    unrepresentableRequest();
  }
  const QByteArray operationBytes = operation.toLatin1();
  if (operationBytes.size() != operation.size()) {
    unrepresentableRequest();
  }
  const QByteArray payload =
      QByteArrayLiteral("{\"arguments\":") + arguments +
      QByteArrayLiteral(",\"operation\":\"") + operationBytes +
      QByteArrayLiteral("\",\"protocol\":\"") + QByteArray(kProtocolV3Id) +
      QByteArrayLiteral("\",\"request_id\":") + QByteArray::number(requestId) +
      QByteArrayLiteral(",\"version\":{\"major\":3,\"minor\":0}}");
  if (payload.isEmpty() || payload.size() > kMaximumFrameBytes) {
    throw ClientError(
        QStringLiteral("ProtocolViolation"),
        QStringLiteral("The shell request exceeded its fixed bound."), true);
  }
  return payload;
}

[[nodiscard]] QString safeMessageForCode(const QString &code) {
  static const QMap<QString, QString> messages{
      {QStringLiteral("AlreadyLocked"),
       QStringLiteral("The synthetic profile is already locked.")},
      {QStringLiteral("AlreadyUnlocked"),
       QStringLiteral("The synthetic profile is already unlocked.")},
      {QStringLiteral("ApprovalRequired"),
       QStringLiteral("Synthetic second-device approval is required.")},
      {QStringLiteral("AttachmentRequestPending"),
       QStringLiteral("A synthetic attachment request is already pending.")},
      {QStringLiteral("AttachmentRequestRequired"),
       QStringLiteral("Start one closed synthetic attachment request first.")},
      {QStringLiteral("CapacityExceeded"),
       QStringLiteral("The fixed synthetic capacity was reached.")},
      {QStringLiteral("DuplicateTerminalResult"),
       QStringLiteral(
           "The synthetic attachment request already has a terminal result.")},
      {QStringLiteral("MoratoriumActive"),
       QStringLiteral("Both independent moratoria remain active.")},
      {QStringLiteral("ProfileLocked"),
       QStringLiteral("The synthetic profile is locked.")},
      {QStringLiteral("RequestNotRetryable"),
       QStringLiteral("The synthetic attachment request is not retryable.")},
      {QStringLiteral("RoomSelectionRequired"),
       QStringLiteral("Select one closed synthetic room first.")},
  };
  const auto iterator = messages.constFind(code);
  if (iterator == messages.cend()) {
    protocolViolation();
  }
  return iterator.value();
}

[[nodiscard]] bool operationAllowsCode(const QString &operation,
                                       const QString &code) {
  if (operation == QStringLiteral("create_profile")) {
    return code == QStringLiteral("CapacityExceeded");
  }
  if (operation == QStringLiteral("approve_second_device") ||
      operation == QStringLiteral("unlock_profile")) {
    return code == QStringLiteral("AlreadyUnlocked") ||
           code == QStringLiteral("ApprovalRequired");
  }
  if (operation == QStringLiteral("lock_profile")) {
    return code == QStringLiteral("AlreadyLocked");
  }
  if (operation == QStringLiteral("verify_contribution_disabled")) {
    return code == QStringLiteral("MoratoriumActive") ||
           code == QStringLiteral("ProfileLocked");
  }
  if (operation == QStringLiteral("select_room")) {
    return code == QStringLiteral("ProfileLocked");
  }
  if (operation == QStringLiteral("timeline_page") ||
      operation == QStringLiteral("search_room") ||
      operation == QStringLiteral("mark_room_read") ||
      operation == QStringLiteral("composer_preview")) {
    return code == QStringLiteral("ProfileLocked") ||
           code == QStringLiteral("RoomSelectionRequired");
  }
  if (operation == QStringLiteral("start_attachment")) {
    return code == QStringLiteral("ProfileLocked") ||
           code == QStringLiteral("RoomSelectionRequired") ||
           code == QStringLiteral("AttachmentRequestPending") ||
           code == QStringLiteral("CapacityExceeded");
  }
  if (operation == QStringLiteral("get_attachment")) {
    return code == QStringLiteral("ProfileLocked") ||
           code == QStringLiteral("RoomSelectionRequired") ||
           code == QStringLiteral("AttachmentRequestRequired");
  }
  if (operation == QStringLiteral("advance_attachment") ||
      operation == QStringLiteral("cancel_attachment")) {
    return code == QStringLiteral("ProfileLocked") ||
           code == QStringLiteral("RoomSelectionRequired") ||
           code == QStringLiteral("AttachmentRequestRequired") ||
           code == QStringLiteral("DuplicateTerminalResult");
  }
  if (operation == QStringLiteral("retry_attachment")) {
    return code == QStringLiteral("ProfileLocked") ||
           code == QStringLiteral("RoomSelectionRequired") ||
           code == QStringLiteral("AttachmentRequestRequired") ||
           code == QStringLiteral("RequestNotRetryable") ||
           code == QStringLiteral("CapacityExceeded");
  }
  return false;
}

[[noreturn]] void throwDecodedHostError(const JsonValue &value,
                                        const QString &operation) {
  const auto &object = requireObject(value);
  const QString code = requireString(required(object, QStringLiteral("code")));
  if (code == QStringLiteral("MoratoriumActive")) {
    requireKeys(object, {
                            QStringLiteral("code"),
                            QStringLiteral("moratorium"),
                        });
    requireExactString(required(object, QStringLiteral("moratorium")),
                       QStringLiteral("both"));
  } else {
    requireKeys(object, {QStringLiteral("code")});
  }
  if (!operationAllowsCode(operation, code)) {
    protocolViolation();
  }
  throw ClientError(code, safeMessageForCode(code), false);
}

[[nodiscard]] AttachmentStateV3 decodeAttachmentState(const JsonValue &value) {
  const auto &object = requireObject(value);
  const QString status =
      requireString(required(object, QStringLiteral("status")));
  AttachmentStateV3 state;
  if (status == QStringLiteral("queued")) {
    requireKeys(object, {QStringLiteral("status")});
    state.kind = AttachmentStateKindV3::Queued;
    return state;
  }
  if (status == QStringLiteral("in-progress")) {
    requireKeys(object, {
                            QStringLiteral("progress_basis_points"),
                            QStringLiteral("status"),
                        });
    state.kind = AttachmentStateKindV3::InProgress;
    state.progressBasisPoints = requireInteger(
        required(object, QStringLiteral("progress_basis_points")));
    if (state.progressBasisPoints != 2'500 &&
        state.progressBasisPoints != 5'000 &&
        state.progressBasisPoints != 7'500) {
      protocolViolation();
    }
    return state;
  }
  if (status == QStringLiteral("ready")) {
    requireKeys(object, {QStringLiteral("status")});
    state.kind = AttachmentStateKindV3::Ready;
    state.progressBasisPoints = 10'000;
    return state;
  }
  if (status == QStringLiteral("cancelled")) {
    requireKeys(object, {QStringLiteral("reason"), QStringLiteral("status")});
    requireExactString(required(object, QStringLiteral("reason")),
                       QStringLiteral("user"));
    state.kind = AttachmentStateKindV3::Cancelled;
    state.reason = QStringLiteral("user");
    return state;
  }
  if (status == QStringLiteral("failed")) {
    requireKeys(object, {
                            QStringLiteral("code"),
                            QStringLiteral("retryable"),
                            QStringLiteral("status"),
                        });
    state.failureCode = requireString(required(object, QStringLiteral("code")));
    if (state.failureCode != QStringLiteral("synthetic-transient") &&
        state.failureCode != QStringLiteral("deadline-expired")) {
      protocolViolation();
    }
    state.kind = AttachmentStateKindV3::Failed;
    state.retryable =
        requireBoolean(required(object, QStringLiteral("retryable")));
    return state;
  }
  protocolViolation();
}

[[nodiscard]] AttachmentViewV3 decodeAttachment(const JsonValue &value,
                                                const QString &expectedKind) {
  if (!validAttachmentKind(expectedKind)) {
    protocolViolation();
  }
  const auto &object = requireObject(value);
  requireKeys(object, {
                          QStringLiteral("declared_size_bytes"),
                          QStringLiteral("display_name"),
                          QStringLiteral("kind"),
                          QStringLiteral("media_type"),
                          QStringLiteral("state"),
                      });
  AttachmentViewV3 attachment;
  attachment.kind = requireString(required(object, QStringLiteral("kind")));
  attachment.displayName =
      requireString(required(object, QStringLiteral("display_name")));
  attachment.mediaType =
      requireString(required(object, QStringLiteral("media_type")));
  attachment.declaredSizeBytes =
      requireInteger(required(object, QStringLiteral("declared_size_bytes")));
  attachment.state =
      decodeAttachmentState(required(object, QStringLiteral("state")));
  if (attachment.kind != expectedKind) {
    protocolViolation();
  }
  if (attachment.kind == QStringLiteral("synthetic-image-metadata")) {
    if (attachment.displayName !=
            QStringLiteral("synthetic-image-metadata.bin") ||
        attachment.mediaType != QStringLiteral("image") ||
        attachment.declaredSizeBytes != 32'768) {
      protocolViolation();
    }
  } else if (attachment.displayName !=
                 QStringLiteral("synthetic-document-metadata.bin") ||
             attachment.mediaType != QStringLiteral("document") ||
             attachment.declaredSizeBytes != 65'536) {
    protocolViolation();
  }
  return attachment;
}

} // namespace

bool AttachmentStateV3::pending() const noexcept {
  return kind == AttachmentStateKindV3::Queued ||
         kind == AttachmentStateKindV3::InProgress;
}

QByteArray encodeV3Request(const std::uint64_t requestId,
                           const QString &operation, const QString &resource) {
  static const QSet<QString> noArgumentOperations{
      QStringLiteral("get_status"),
      QStringLiteral("create_profile"),
      QStringLiteral("approve_second_device"),
      QStringLiteral("unlock_profile"),
      QStringLiteral("lock_profile"),
      QStringLiteral("mark_room_read"),
      QStringLiteral("get_attachment"),
      QStringLiteral("advance_attachment"),
      QStringLiteral("cancel_attachment"),
      QStringLiteral("retry_attachment"),
  };
  static const QSet<QString> resources{
      QStringLiteral("storage"),
      QStringLiteral("bandwidth"),
      QStringLiteral("compute"),
  };
  const bool contribution =
      operation == QStringLiteral("verify_contribution_disabled");
  if ((!contribution && !noArgumentOperations.contains(operation)) ||
      (contribution && !resources.contains(resource)) ||
      (!contribution && !resource.isEmpty())) {
    unrepresentableRequest();
  }
  const QByteArray arguments =
      contribution ? QByteArrayLiteral("{\"resource\":\"") +
                         resource.toLatin1() + QByteArrayLiteral("\"}")
                   : QByteArrayLiteral("{}");
  return encodeEnvelope(requestId, operation, arguments);
}

QByteArray encodeV3SelectRoomRequest(const std::uint64_t requestId,
                                     const QString &selector) {
  if (!roomSelectors().contains(selector)) {
    unrepresentableRequest();
  }
  return encodeEnvelope(requestId, QStringLiteral("select_room"),
                        QByteArrayLiteral("{\"room\":\"") +
                            selector.toLatin1() + QByteArrayLiteral("\"}"));
}

QByteArray encodeV3TimelinePageRequest(const std::uint64_t requestId,
                                       const std::uint64_t start,
                                       const std::uint64_t count) {
  if (start >= kTimelineTotal || count == 0 ||
      count > kMaximumTimelinePageItems) {
    unrepresentableRequest();
  }
  return encodeEnvelope(requestId, QStringLiteral("timeline_page"),
                        QByteArrayLiteral("{\"count\":") +
                            QByteArray::number(count) +
                            QByteArrayLiteral(",\"start\":") +
                            QByteArray::number(start) + QByteArrayLiteral("}"));
}

QByteArray encodeV3SearchRoomRequest(const std::uint64_t requestId,
                                     const QString &term,
                                     const std::uint64_t maximumResults) {
  static const QSet<QString> terms{
      QStringLiteral("status"),
      QStringLiteral("attachment"),
      QStringLiteral("retry"),
  };
  if (!terms.contains(term) || maximumResults == 0 ||
      maximumResults > kMaximumSearchResults) {
    unrepresentableRequest();
  }
  return encodeEnvelope(requestId, QStringLiteral("search_room"),
                        QByteArrayLiteral("{\"maximum_results\":") +
                            QByteArray::number(maximumResults) +
                            QByteArrayLiteral(",\"term\":\"") +
                            term.toLatin1() + QByteArrayLiteral("\"}"));
}

QByteArray
encodeV3ComposerPreviewRequest(const std::uint64_t requestId,
                               const QString &templateSelector,
                               const QVector<QString> &attachmentKinds) {
  if (!validComposerTemplate(templateSelector) || attachmentKinds.size() > 4) {
    unrepresentableRequest();
  }
  QByteArray attachments = QByteArrayLiteral("[");
  for (qsizetype index = 0; index < attachmentKinds.size(); ++index) {
    const QString &kind = attachmentKinds.at(index);
    if (!validAttachmentKind(kind)) {
      unrepresentableRequest();
    }
    if (index != 0) {
      attachments.append(',');
    }
    attachments.append('"');
    attachments.append(kind.toLatin1());
    attachments.append('"');
  }
  attachments.append(']');
  return encodeEnvelope(requestId, QStringLiteral("composer_preview"),
                        QByteArrayLiteral("{\"attachments\":") + attachments +
                            QByteArrayLiteral(",\"template\":\"") +
                            templateSelector.toLatin1() +
                            QByteArrayLiteral("\"}"));
}

QByteArray encodeV3StartAttachmentRequest(const std::uint64_t requestId,
                                          const QString &attachmentKind,
                                          const QString &completion) {
  if (!validAttachmentKind(attachmentKind) ||
      (completion != QStringLiteral("succeed") &&
       completion != QStringLiteral("retryable-failure"))) {
    unrepresentableRequest();
  }
  return encodeEnvelope(requestId, QStringLiteral("start_attachment"),
                        QByteArrayLiteral("{\"attachment\":\"") +
                            attachmentKind.toLatin1() +
                            QByteArrayLiteral("\",\"completion\":\"") +
                            completion.toLatin1() + QByteArrayLiteral("\"}"));
}

DecodedResponse decodeV3Response(const QByteArray &payload,
                                 const std::uint64_t expectedRequestId,
                                 const QString &operation) {
  const JsonValue parsed = parseStrictJson(payload);
  const auto &object = requireObject(parsed);
  requireExactString(required(object, QStringLiteral("protocol")),
                     QString::fromLatin1(kProtocolV3Id));
  static const QString versionKey = QStringLiteral("version");
  const auto &version = requireObject(required(object, versionKey));
  requireKeys(version, {QStringLiteral("major"), QStringLiteral("minor")});
  if (requireInteger(required(version, QStringLiteral("major"))) != 3 ||
      requireInteger(required(version, QStringLiteral("minor"))) != 0 ||
      requireInteger(required(object, QStringLiteral("request_id"))) !=
          expectedRequestId) {
    protocolViolation();
  }
  const bool ok = requireBoolean(required(object, QStringLiteral("ok")));
  if (ok) {
    requireKeys(object, {
                            QStringLiteral("ok"),
                            QStringLiteral("protocol"),
                            QStringLiteral("request_id"),
                            QStringLiteral("result"),
                            QStringLiteral("version"),
                        });
    return {required(object, QStringLiteral("result"))};
  }
  requireKeys(object, {
                          QStringLiteral("error"),
                          QStringLiteral("ok"),
                          QStringLiteral("protocol"),
                          QStringLiteral("request_id"),
                          QStringLiteral("version"),
                      });
  throwDecodedHostError(required(object, QStringLiteral("error")), operation);
}

ComposerViewV3
decodeV3ComposerResult(const JsonValue &result,
                       const QString &expectedRoomSelector,
                       const QString &expectedTemplateSelector,
                       const QVector<QString> &expectedAttachmentKinds) {
  if (!roomSelectors().contains(expectedRoomSelector) ||
      !validComposerTemplate(expectedTemplateSelector) ||
      expectedAttachmentKinds.size() > 4) {
    protocolViolation();
  }
  const auto &root = requireObject(result);
  requireKeys(root, {QStringLiteral("composer")});
  static const QString composerKey = QStringLiteral("composer");
  const auto &object = requireObject(required(root, composerKey));
  requireKeys(object, {
                          QStringLiteral("attachments"),
                          QStringLiteral("room"),
                          QStringLiteral("template"),
                      });
  ComposerViewV3 composer;
  composer.roomSelector =
      requireString(required(object, QStringLiteral("room")));
  composer.templateSelector =
      requireString(required(object, QStringLiteral("template")));
  if (composer.roomSelector != expectedRoomSelector ||
      composer.templateSelector != expectedTemplateSelector) {
    protocolViolation();
  }
  static const QString attachmentsKey = QStringLiteral("attachments");
  const auto &attachments = requireArray(required(object, attachmentsKey));
  if (attachments.size() != expectedAttachmentKinds.size()) {
    protocolViolation();
  }
  composer.attachments.reserve(attachments.size());
  for (qsizetype index = 0; index < attachments.size(); ++index) {
    AttachmentViewV3 attachment = decodeAttachment(
        attachments.at(index), expectedAttachmentKinds.at(index));
    if (attachment.state.kind != AttachmentStateKindV3::Queued) {
      protocolViolation();
    }
    composer.attachments.push_back(std::move(attachment));
  }
  return composer;
}

AttachmentViewV3
decodeV3AttachmentResult(const JsonValue &result,
                         const QString &expectedAttachmentKind) {
  const auto &root = requireObject(result);
  requireKeys(root, {QStringLiteral("attachment")});
  return decodeAttachment(required(root, QStringLiteral("attachment")),
                          expectedAttachmentKind);
}

const QVector<QString> &composerTemplateSelectorsV3() {
  static const QVector<QString> values{
      QStringLiteral("status-check"),
      QStringLiteral("accessibility-check"),
      QStringLiteral("retry-path-check"),
  };
  return values;
}

const QVector<QString> &attachmentKindSelectorsV3() {
  static const QVector<QString> values{
      QStringLiteral("synthetic-image-metadata"),
      QStringLiteral("synthetic-document-metadata"),
  };
  return values;
}

} // namespace Wobbegong
