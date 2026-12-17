#pragma once

#include <QByteArray>
#include <QMap>
#include <QString>
#include <QVector>

#include <cstdint>
#include <stdexcept>

namespace Wobbegong {

inline constexpr qsizetype kMaximumFrameBytes = 64 * 1024;
inline constexpr std::uint64_t kMaximumRequestId = 0x7fff'ffff'ffff'ffffULL;
inline constexpr std::uint64_t kTimelineTotal = 10'000;
inline constexpr std::uint64_t kMaximumTimelinePageItems = 64;
inline constexpr std::uint64_t kMaximumSearchResults = 20;
inline constexpr auto kProtocolId = "org.wobbegong.client-core-stdio/v2";

class ClientError final : public std::runtime_error {
public:
  ClientError(QString code, QString safeMessage, bool terminal);

  [[nodiscard]] const QString &code() const noexcept;
  [[nodiscard]] const QString &safeMessage() const noexcept;
  [[nodiscard]] bool terminal() const noexcept;

private:
  QString m_code;
  QString m_safeMessage;
  bool m_terminal;
};

struct JsonValue final {
  enum class Type { Boolean, Integer, String, Array, Object };

  Type type = Type::Boolean;
  bool boolean = false;
  std::uint64_t integer = 0;
  QString string;
  QVector<JsonValue> array;
  QMap<QString, JsonValue> object;
};

struct ServiceStatus final {
  bool experimentalLinuxSpike = false;
  bool localOnly = false;
  bool networkIoAvailable = true;
  bool stableProjection = true;
  bool platformSupported = true;

  [[nodiscard]] bool isExactExperimentalStatus() const noexcept;
};

struct ProfileView final {
  QString lockState;
  QString approval;
  QString recoveryWarning;

  [[nodiscard]] bool locked() const noexcept;
};

struct RoomView final {
  QString title;
  std::uint64_t unreadCount = 0;
};

struct TimelineItemView final {
  std::uint64_t ordinal = 0;
  QString kind;
  QString accessibleLabel;
};

struct SelectedRoomView final {
  QString selector;
  QString title;
  std::uint64_t unreadCount = 0;
};

struct TimelinePageView final {
  bool hasMore = false;
  QVector<TimelineItemView> items;
  std::uint64_t nextStart = 0;
  std::uint64_t totalItems = 0;
};

struct SearchView final {
  QVector<TimelineItemView> items;
  bool truncated = false;
};

struct UnreadRoomView final {
  QString selector;
  std::uint64_t unreadCount = 0;
};

struct UnreadView final {
  QVector<UnreadRoomView> rooms;
  std::uint64_t totalUnread = 0;
};

struct ContributionView final {
  QString resource;
  bool enabled = false;
  QString explanation;
};

struct Snapshot final {
  ProfileView profile;
  ServiceStatus status;
  QString communityTitle;
  QVector<RoomView> rooms;
  QVector<TimelineItemView> timeline;
  std::uint64_t timelineTotal = 0;
  QVector<ContributionView> contributions;

  [[nodiscard]] bool containsProjectedContent() const noexcept;
};

struct DecodedResponse final {
  JsonValue result;
};

[[nodiscard]] JsonValue parseStrictJson(const QByteArray &payload);
[[nodiscard]] QByteArray encodeRequest(std::uint64_t requestId,
                                       const QString &operation,
                                       const QString &resource = {});
[[nodiscard]] QByteArray encodeSelectRoomRequest(std::uint64_t requestId,
                                                 const QString &selector);
[[nodiscard]] QByteArray encodeTimelinePageRequest(std::uint64_t requestId,
                                                   std::uint64_t start,
                                                   std::uint64_t count);
[[nodiscard]] QByteArray encodeSearchRoomRequest(std::uint64_t requestId,
                                                 const QString &term,
                                                 std::uint64_t maximumResults);
[[nodiscard]] DecodedResponse decodeResponse(const QByteArray &payload,
                                             std::uint64_t expectedRequestId,
                                             const QString &operation);
[[nodiscard]] ServiceStatus decodeStatusResult(const JsonValue &result);
[[nodiscard]] Snapshot decodeSnapshotResult(const JsonValue &result,
                                            const QString &operation);
[[nodiscard]] Snapshot
decodeSnapshotResult(const JsonValue &result, const QString &operation,
                     const QVector<std::uint64_t> &expectedUnreadCounts);
[[nodiscard]] SelectedRoomView
decodeSelectedRoomResult(const JsonValue &result, const QString &selector,
                         std::uint64_t expectedUnreadCount);
[[nodiscard]] TimelinePageView decodeTimelinePageResult(const JsonValue &result,
                                                        std::uint64_t start,
                                                        std::uint64_t count);
[[nodiscard]] SearchView decodeSearchResult(const JsonValue &result,
                                            const QString &term,
                                            std::uint64_t maximumResults);
[[nodiscard]] UnreadView
decodeUnreadResult(const JsonValue &result,
                   const QVector<std::uint64_t> &expectedUnreadCounts);

[[nodiscard]] const QString &recoveryWarning();
[[nodiscard]] const QString &communityTitle();
[[nodiscard]] const QVector<QString> &roomTitles();
[[nodiscard]] const QVector<QString> &roomSelectors();
[[nodiscard]] const QVector<std::uint64_t> &roomUnreadCounts();
[[nodiscard]] const QVector<QString> &timelineKinds();
[[nodiscard]] const QMap<QString, QString> &timelineLabels();
[[nodiscard]] const QVector<QString> &contributionResources();
[[nodiscard]] const QMap<QString, QString> &contributionExplanations();

} // namespace Wobbegong
