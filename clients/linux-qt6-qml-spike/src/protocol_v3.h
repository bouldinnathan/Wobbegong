#pragma once

#include "protocol.h"

#include <QByteArray>
#include <QString>
#include <QVector>

#include <cstdint>

namespace Wobbegong {

inline constexpr auto kProtocolV3Id = "org.wobbegong.client-core-stdio/v3";

enum class AttachmentStateKindV3 {
  Queued,
  InProgress,
  Ready,
  Cancelled,
  Failed,
};

struct AttachmentStateV3 final {
  AttachmentStateKindV3 kind = AttachmentStateKindV3::Queued;
  std::uint64_t progressBasisPoints = 0;
  QString reason;
  QString failureCode;
  bool retryable = false;

  [[nodiscard]] bool pending() const noexcept;
  [[nodiscard]] bool operator==(const AttachmentStateV3 &) const = default;
};

struct AttachmentViewV3 final {
  QString kind;
  QString displayName;
  QString mediaType;
  std::uint64_t declaredSizeBytes = 0;
  AttachmentStateV3 state;

  [[nodiscard]] bool operator==(const AttachmentViewV3 &) const = default;
};

struct ComposerViewV3 final {
  QString roomSelector;
  QString templateSelector;
  QVector<AttachmentViewV3> attachments;
};

[[nodiscard]] QByteArray encodeV3Request(std::uint64_t requestId,
                                         const QString &operation,
                                         const QString &resource = {});
[[nodiscard]] QByteArray encodeV3SelectRoomRequest(std::uint64_t requestId,
                                                   const QString &selector);
[[nodiscard]] QByteArray encodeV3TimelinePageRequest(std::uint64_t requestId,
                                                     std::uint64_t start,
                                                     std::uint64_t count);
[[nodiscard]] QByteArray
encodeV3SearchRoomRequest(std::uint64_t requestId, const QString &term,
                          std::uint64_t maximumResults);
[[nodiscard]] QByteArray
encodeV3ComposerPreviewRequest(std::uint64_t requestId,
                               const QString &templateSelector,
                               const QVector<QString> &attachmentKinds);
[[nodiscard]] QByteArray
encodeV3StartAttachmentRequest(std::uint64_t requestId,
                               const QString &attachmentKind,
                               const QString &completion);

[[nodiscard]] DecodedResponse decodeV3Response(const QByteArray &payload,
                                               std::uint64_t expectedRequestId,
                                               const QString &operation);
[[nodiscard]] ComposerViewV3
decodeV3ComposerResult(const JsonValue &result,
                       const QString &expectedRoomSelector,
                       const QString &expectedTemplateSelector,
                       const QVector<QString> &expectedAttachmentKinds);
[[nodiscard]] AttachmentViewV3
decodeV3AttachmentResult(const JsonValue &result,
                         const QString &expectedAttachmentKind);

[[nodiscard]] const QVector<QString> &composerTemplateSelectorsV3();
[[nodiscard]] const QVector<QString> &attachmentKindSelectorsV3();

} // namespace Wobbegong
