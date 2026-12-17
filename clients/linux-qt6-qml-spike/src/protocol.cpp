#include "protocol.h"

#include <QSet>
#include <QStringDecoder>

#include <algorithm>
#include <limits>
#include <utility>

namespace Wobbegong {
namespace {

constexpr qsizetype kMaximumJsonDepth = 8;
constexpr qsizetype kMaximumStringBytes = 4 * 1024;
constexpr qsizetype kMaximumCollectionItems = 128;
constexpr qsizetype kMaximumObjectKeys = 32;
constexpr qsizetype kMaximumKeyBytes = 64;
constexpr qsizetype kMaximumTimelineItems =
    static_cast<qsizetype>(kMaximumTimelinePageItems);

[[noreturn]] void protocolViolation() {
  throw ClientError(QStringLiteral("ProtocolViolation"),
                    QStringLiteral("The core response was malformed."), true);
}

[[nodiscard]] bool isJsonWhitespace(const QChar character) noexcept {
  return character == u' ' || character == u'\t' || character == u'\n' ||
         character == u'\r';
}

[[nodiscard]] bool isAsciiDigit(const QChar character) noexcept {
  return character >= u'0' && character <= u'9';
}

[[nodiscard]] int hexDigit(const QChar character) noexcept {
  if (character >= u'0' && character <= u'9') {
    return character.unicode() - u'0';
  }
  if (character >= u'a' && character <= u'f') {
    return character.unicode() - u'a' + 10;
  }
  if (character >= u'A' && character <= u'F') {
    return character.unicode() - u'A' + 10;
  }
  return -1;
}

[[nodiscard]] bool validKey(const QString &key) {
  const QByteArray encoded = key.toLatin1();
  if (encoded.size() != key.size() || encoded.isEmpty() ||
      encoded.size() > kMaximumKeyBytes || encoded.front() < 'a' ||
      encoded.front() > 'z') {
    return false;
  }
  return std::all_of(encoded.cbegin() + 1, encoded.cend(),
                     [](const char value) {
                       return (value >= 'a' && value <= 'z') ||
                              (value >= '0' && value <= '9') || value == '_';
                     });
}

class Parser final {
public:
  explicit Parser(const QByteArray &payload) {
    if (payload.isEmpty() || payload.size() > kMaximumFrameBytes) {
      protocolViolation();
    }
    QStringDecoder decoder(QStringDecoder::Utf8);
    m_text = decoder(payload);
    if (decoder.hasError()) {
      protocolViolation();
    }
  }

  [[nodiscard]] JsonValue parse() {
    JsonValue value = parseValue(0);
    skipWhitespace();
    if (m_position != m_text.size()) {
      protocolViolation();
    }
    return value;
  }

private:
  [[nodiscard]] JsonValue parseValue(const qsizetype depth) {
    if (depth > kMaximumJsonDepth) {
      protocolViolation();
    }
    skipWhitespace();
    if (m_position >= m_text.size()) {
      protocolViolation();
    }
    const QChar next = m_text.at(m_position);
    if (next == u'{') {
      return parseObject(depth);
    }
    if (next == u'[') {
      return parseArray(depth);
    }
    if (next == u'"') {
      JsonValue result;
      result.type = JsonValue::Type::String;
      result.string = parseString();
      return result;
    }
    if (next == u't') {
      consumeLiteral(QStringLiteral("true"));
      JsonValue result;
      result.type = JsonValue::Type::Boolean;
      result.boolean = true;
      return result;
    }
    if (next == u'f') {
      consumeLiteral(QStringLiteral("false"));
      JsonValue result;
      result.type = JsonValue::Type::Boolean;
      result.boolean = false;
      return result;
    }
    if (isAsciiDigit(next)) {
      JsonValue result;
      result.type = JsonValue::Type::Integer;
      result.integer = parseInteger();
      return result;
    }
    protocolViolation();
  }

  [[nodiscard]] JsonValue parseObject(const qsizetype depth) {
    ++m_position;
    JsonValue result;
    result.type = JsonValue::Type::Object;
    skipWhitespace();
    if (consume(u'}')) {
      return result;
    }
    while (true) {
      skipWhitespace();
      if (m_position >= m_text.size() || m_text.at(m_position) != u'"') {
        protocolViolation();
      }
      const QString key = parseString();
      if (!validKey(key) || result.object.contains(key) ||
          result.object.size() >= kMaximumObjectKeys) {
        protocolViolation();
      }
      skipWhitespace();
      if (!consume(u':')) {
        protocolViolation();
      }
      result.object.insert(key, parseValue(depth + 1));
      skipWhitespace();
      if (consume(u'}')) {
        return result;
      }
      if (!consume(u',')) {
        protocolViolation();
      }
    }
  }

  [[nodiscard]] JsonValue parseArray(const qsizetype depth) {
    ++m_position;
    JsonValue result;
    result.type = JsonValue::Type::Array;
    skipWhitespace();
    if (consume(u']')) {
      return result;
    }
    while (true) {
      if (result.array.size() >= kMaximumCollectionItems) {
        protocolViolation();
      }
      result.array.push_back(parseValue(depth + 1));
      skipWhitespace();
      if (consume(u']')) {
        return result;
      }
      if (!consume(u',')) {
        protocolViolation();
      }
    }
  }

  [[nodiscard]] QString parseString() {
    if (!consume(u'"')) {
      protocolViolation();
    }
    QString result;
    while (m_position < m_text.size()) {
      const QChar character = m_text.at(m_position++);
      if (character == u'"') {
        const QByteArray encoded = result.toUtf8();
        if (encoded.size() > kMaximumStringBytes ||
            result.contains(QChar::Null)) {
          protocolViolation();
        }
        return result;
      }
      if (character.unicode() < 0x20) {
        protocolViolation();
      }
      if (character == u'\\') {
        appendEscape(result);
        continue;
      }
      if (character.isHighSurrogate()) {
        if (m_position >= m_text.size() ||
            !m_text.at(m_position).isLowSurrogate()) {
          protocolViolation();
        }
        result.append(character);
        result.append(m_text.at(m_position++));
        continue;
      }
      if (character.isLowSurrogate()) {
        protocolViolation();
      }
      result.append(character);
    }
    protocolViolation();
  }

  void appendEscape(QString &result) {
    if (m_position >= m_text.size()) {
      protocolViolation();
    }
    const QChar escape = m_text.at(m_position++);
    switch (escape.unicode()) {
    case '"':
      result.append(u'"');
      return;
    case '\\':
      result.append(u'\\');
      return;
    case '/':
      result.append(u'/');
      return;
    case 'b':
      result.append(u'\b');
      return;
    case 'f':
      result.append(u'\f');
      return;
    case 'n':
      result.append(u'\n');
      return;
    case 'r':
      result.append(u'\r');
      return;
    case 't':
      result.append(u'\t');
      return;
    case 'u':
      break;
    default:
      protocolViolation();
    }

    const char16_t first = parseCodeUnit();
    if (QChar::isHighSurrogate(first)) {
      if (m_position + 1 >= m_text.size() || m_text.at(m_position) != u'\\' ||
          m_text.at(m_position + 1) != u'u') {
        protocolViolation();
      }
      m_position += 2;
      const char16_t second = parseCodeUnit();
      if (!QChar::isLowSurrogate(second)) {
        protocolViolation();
      }
      result.append(QChar(first));
      result.append(QChar(second));
      return;
    }
    if (QChar::isLowSurrogate(first)) {
      protocolViolation();
    }
    result.append(QChar(first));
  }

  [[nodiscard]] char16_t parseCodeUnit() {
    if (m_position + 4 > m_text.size()) {
      protocolViolation();
    }
    unsigned value = 0;
    for (int index = 0; index < 4; ++index) {
      const int digit = hexDigit(m_text.at(m_position++));
      if (digit < 0) {
        protocolViolation();
      }
      value = (value << 4U) | static_cast<unsigned>(digit);
    }
    return static_cast<char16_t>(value);
  }

  [[nodiscard]] std::uint64_t parseInteger() {
    const qsizetype start = m_position;
    if (m_text.at(m_position) == u'0') {
      ++m_position;
      if (m_position < m_text.size() && isAsciiDigit(m_text.at(m_position))) {
        protocolViolation();
      }
      return 0;
    }
    std::uint64_t value = 0;
    while (m_position < m_text.size() && isAsciiDigit(m_text.at(m_position))) {
      const auto digit =
          static_cast<std::uint64_t>(m_text.at(m_position++).unicode() - u'0');
      if (value > (kMaximumRequestId - digit) / 10U) {
        protocolViolation();
      }
      value = value * 10U + digit;
    }
    if (m_position == start) {
      protocolViolation();
    }
    return value;
  }

  void consumeLiteral(const QString &literal) {
    if (m_position + literal.size() > m_text.size() ||
        m_text.sliced(m_position, literal.size()) != literal) {
      protocolViolation();
    }
    m_position += literal.size();
  }

  [[nodiscard]] bool consume(const QChar expected) {
    if (m_position < m_text.size() && m_text.at(m_position) == expected) {
      ++m_position;
      return true;
    }
    return false;
  }

  void skipWhitespace() {
    while (m_position < m_text.size() &&
           isJsonWhitespace(m_text.at(m_position))) {
      ++m_position;
    }
  }

  QString m_text;
  qsizetype m_position = 0;
};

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

[[nodiscard]] bool requireBoolean(const JsonValue &value) {
  if (value.type != JsonValue::Type::Boolean) {
    protocolViolation();
  }
  return value.boolean;
}

[[nodiscard]] std::uint64_t
requireInteger(const JsonValue &value,
               const std::uint64_t maximum = kMaximumRequestId) {
  if (value.type != JsonValue::Type::Integer || value.integer > maximum) {
    protocolViolation();
  }
  return value.integer;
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
                 std::initializer_list<QString> expected) {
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

[[nodiscard]] ProfileView decodeProfile(const JsonValue &value) {
  const auto &object = requireObject(value);
  requireKeys(object, {
                          QStringLiteral("approval"),
                          QStringLiteral("lock_state"),
                          QStringLiteral("recovery_warning"),
                      });
  ProfileView profile;
  profile.lockState =
      requireString(required(object, QStringLiteral("lock_state")));
  profile.approval =
      requireString(required(object, QStringLiteral("approval")));
  profile.recoveryWarning =
      requireString(required(object, QStringLiteral("recovery_warning")));
  if ((profile.lockState != QStringLiteral("locked") &&
       profile.lockState != QStringLiteral("unlocked")) ||
      (profile.approval != QStringLiteral("pending") &&
       profile.approval != QStringLiteral("approved")) ||
      (profile.lockState == QStringLiteral("unlocked") &&
       profile.approval != QStringLiteral("approved")) ||
      profile.recoveryWarning != recoveryWarning()) {
    protocolViolation();
  }
  return profile;
}

[[nodiscard]] ServiceStatus decodeStatus(const JsonValue &value) {
  const auto &object = requireObject(value);
  requireKeys(object, {
                          QStringLiteral("experimental_linux_spike"),
                          QStringLiteral("local_only"),
                          QStringLiteral("network_io_available"),
                          QStringLiteral("platform_supported"),
                          QStringLiteral("stable_projection"),
                      });
  ServiceStatus status;
  status.experimentalLinuxSpike = requireBoolean(
      required(object, QStringLiteral("experimental_linux_spike")));
  status.localOnly =
      requireBoolean(required(object, QStringLiteral("local_only")));
  status.networkIoAvailable =
      requireBoolean(required(object, QStringLiteral("network_io_available")));
  status.platformSupported =
      requireBoolean(required(object, QStringLiteral("platform_supported")));
  status.stableProjection =
      requireBoolean(required(object, QStringLiteral("stable_projection")));
  if (!status.isExactExperimentalStatus()) {
    protocolViolation();
  }
  return status;
}

[[nodiscard]] QString safeMessageForCode(const QString &code) {
  static const QMap<QString, QString> messages{
      {QStringLiteral("AlreadyLocked"),
       QStringLiteral("The synthetic profile is already locked.")},
      {QStringLiteral("AlreadyUnlocked"),
       QStringLiteral("The synthetic profile is already unlocked.")},
      {QStringLiteral("ApprovalRequired"),
       QStringLiteral("Synthetic second-device approval is required.")},
      {QStringLiteral("CapacityExceeded"),
       QStringLiteral("The fixed synthetic capacity was reached.")},
      {QStringLiteral("LimitExceeded"),
       QStringLiteral("A fixed protocol bound was exceeded.")},
      {QStringLiteral("MoratoriumActive"),
       QStringLiteral("Both independent moratoria remain active.")},
      {QStringLiteral("ProfileLocked"),
       QStringLiteral("The synthetic profile is locked.")},
      {QStringLiteral("RoomSelectionRequired"),
       QStringLiteral("Select one closed synthetic room first.")},
      {QStringLiteral("VersionMismatch"),
       QStringLiteral("The core host requires a different API version.")},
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
      operation == QStringLiteral("mark_room_read")) {
    return code == QStringLiteral("ProfileLocked") ||
           code == QStringLiteral("RoomSelectionRequired");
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

} // namespace

ClientError::ClientError(QString code, QString safeMessage, const bool terminal)
    : std::runtime_error(safeMessage.toStdString()), m_code(std::move(code)),
      m_safeMessage(std::move(safeMessage)), m_terminal(terminal) {}

const QString &ClientError::code() const noexcept { return m_code; }

const QString &ClientError::safeMessage() const noexcept {
  return m_safeMessage;
}

bool ClientError::terminal() const noexcept { return m_terminal; }

bool ServiceStatus::isExactExperimentalStatus() const noexcept {
  return experimentalLinuxSpike && localOnly && !networkIoAvailable &&
         !stableProjection && !platformSupported;
}

bool ProfileView::locked() const noexcept {
  return lockState == QStringLiteral("locked");
}

bool Snapshot::containsProjectedContent() const noexcept {
  return !communityTitle.isEmpty() || !rooms.isEmpty() || !timeline.isEmpty() ||
         timelineTotal != 0 || !contributions.isEmpty();
}

JsonValue parseStrictJson(const QByteArray &payload) {
  return Parser(payload).parse();
}

namespace {

[[nodiscard]] QByteArray encodeEnvelope(const std::uint64_t requestId,
                                        const QString &operation,
                                        const QByteArray &arguments) {
  if (requestId == 0 || requestId > kMaximumRequestId || operation.isEmpty() ||
      arguments.isEmpty()) {
    throw ClientError(
        QStringLiteral("ProtocolViolation"),
        QStringLiteral("The shell request was not representable."), true);
  }
  const QByteArray payload =
      QByteArrayLiteral("{\"arguments\":") + arguments +
      QByteArrayLiteral(",\"operation\":\"") + operation.toLatin1() +
      QByteArrayLiteral("\",\"protocol\":\"") + QByteArray(kProtocolId) +
      QByteArrayLiteral("\",\"request_id\":") + QByteArray::number(requestId) +
      QByteArrayLiteral(",\"version\":{\"major\":2,\"minor\":0}}");
  if (payload.isEmpty() || payload.size() > kMaximumFrameBytes) {
    throw ClientError(
        QStringLiteral("ProtocolViolation"),
        QStringLiteral("The shell request exceeded its fixed bound."), true);
  }
  return payload;
}

[[noreturn]] void unrepresentableRequest() {
  throw ClientError(QStringLiteral("ProtocolViolation"),
                    QStringLiteral("The shell request was not representable."),
                    true);
}

} // namespace

QByteArray encodeRequest(const std::uint64_t requestId,
                         const QString &operation, const QString &resource) {
  static const QSet<QString> noArgumentOperations{
      QStringLiteral("get_status"),
      QStringLiteral("create_profile"),
      QStringLiteral("approve_second_device"),
      QStringLiteral("unlock_profile"),
      QStringLiteral("lock_profile"),
      QStringLiteral("mark_room_read"),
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

  QByteArray arguments = QByteArrayLiteral("{}");
  if (contribution) {
    arguments = QByteArrayLiteral("{\"resource\":\"") + resource.toLatin1() +
                QByteArrayLiteral("\"}");
  }
  return encodeEnvelope(requestId, operation, arguments);
}

QByteArray encodeSelectRoomRequest(const std::uint64_t requestId,
                                   const QString &selector) {
  if (!roomSelectors().contains(selector)) {
    unrepresentableRequest();
  }
  return encodeEnvelope(requestId, QStringLiteral("select_room"),
                        QByteArrayLiteral("{\"room\":\"") +
                            selector.toLatin1() + QByteArrayLiteral("\"}"));
}

QByteArray encodeTimelinePageRequest(const std::uint64_t requestId,
                                     const std::uint64_t start,
                                     const std::uint64_t count) {
  if (start >= kTimelineTotal || count == 0 ||
      count > kMaximumTimelinePageItems) {
    unrepresentableRequest();
  }
  const QByteArray arguments =
      QByteArrayLiteral("{\"count\":") + QByteArray::number(count) +
      QByteArrayLiteral(",\"start\":") + QByteArray::number(start) +
      QByteArrayLiteral("}");
  return encodeEnvelope(requestId, QStringLiteral("timeline_page"), arguments);
}

QByteArray encodeSearchRoomRequest(const std::uint64_t requestId,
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
  const QByteArray arguments = QByteArrayLiteral("{\"maximum_results\":") +
                               QByteArray::number(maximumResults) +
                               QByteArrayLiteral(",\"term\":\"") +
                               term.toLatin1() + QByteArrayLiteral("\"}");
  return encodeEnvelope(requestId, QStringLiteral("search_room"), arguments);
}

DecodedResponse decodeResponse(const QByteArray &payload,
                               const std::uint64_t expectedRequestId,
                               const QString &operation) {
  const JsonValue parsed = parseStrictJson(payload);
  const auto &object = requireObject(parsed);
  requireExactString(required(object, QStringLiteral("protocol")),
                     QString::fromLatin1(kProtocolId));

  static const QString versionKey = QStringLiteral("version");
  const auto &version = requireObject(required(object, versionKey));
  requireKeys(version, {QStringLiteral("major"), QStringLiteral("minor")});
  if (requireInteger(required(version, QStringLiteral("major"))) != 2 ||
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

ServiceStatus decodeStatusResult(const JsonValue &result) {
  const auto &object = requireObject(result);
  requireKeys(object, {QStringLiteral("status")});
  return decodeStatus(required(object, QStringLiteral("status")));
}

Snapshot decodeSnapshotResult(const JsonValue &result,
                              const QString &operation) {
  return decodeSnapshotResult(result, operation, roomUnreadCounts());
}

Snapshot
decodeSnapshotResult(const JsonValue &result, const QString &operation,
                     const QVector<std::uint64_t> &expectedUnreadCounts) {
  const auto &object = requireObject(result);
  Snapshot snapshot;
  if (object.size() == 2 && object.contains(QStringLiteral("profile")) &&
      object.contains(QStringLiteral("status"))) {
    snapshot.profile =
        decodeProfile(required(object, QStringLiteral("profile")));
    snapshot.status = decodeStatus(required(object, QStringLiteral("status")));
    if (!snapshot.profile.locked()) {
      protocolViolation();
    }
    const QString expectedApproval =
        operation == QStringLiteral("create_profile")
            ? QStringLiteral("pending")
            : QStringLiteral("approved");
    if ((operation != QStringLiteral("create_profile") &&
         operation != QStringLiteral("approve_second_device") &&
         operation != QStringLiteral("lock_profile")) ||
        snapshot.profile.approval != expectedApproval) {
      protocolViolation();
    }
    return snapshot;
  }

  requireKeys(object, {
                          QStringLiteral("community_title"),
                          QStringLiteral("contributions"),
                          QStringLiteral("profile"),
                          QStringLiteral("rooms"),
                          QStringLiteral("status"),
                          QStringLiteral("timeline"),
                          QStringLiteral("timeline_total"),
                      });
  snapshot.profile = decodeProfile(required(object, QStringLiteral("profile")));
  snapshot.status = decodeStatus(required(object, QStringLiteral("status")));
  if (snapshot.profile.locked()) {
    protocolViolation();
  }
  if (operation != QStringLiteral("unlock_profile") ||
      snapshot.profile.approval != QStringLiteral("approved")) {
    protocolViolation();
  }
  snapshot.communityTitle =
      requireString(required(object, QStringLiteral("community_title")));
  if (snapshot.communityTitle != communityTitle()) {
    protocolViolation();
  }

  static const QString roomsKey = QStringLiteral("rooms");
  const auto &rawRooms = requireArray(required(object, roomsKey));
  if (rawRooms.size() != roomTitles().size() ||
      expectedUnreadCounts.size() != roomTitles().size()) {
    protocolViolation();
  }
  for (qsizetype index = 0; index < rawRooms.size(); ++index) {
    const auto &roomObject = requireObject(rawRooms.at(index));
    requireKeys(roomObject, {
                                QStringLiteral("title"),
                                QStringLiteral("unread_count"),
                            });
    RoomView room;
    room.title = requireString(required(roomObject, QStringLiteral("title")));
    room.unreadCount = requireInteger(
        required(roomObject, QStringLiteral("unread_count")), 10'000);
    if (room.title != roomTitles().at(index) ||
        room.unreadCount != expectedUnreadCounts.at(index)) {
      protocolViolation();
    }
    snapshot.rooms.push_back(std::move(room));
  }

  static const QString timelineKey = QStringLiteral("timeline");
  const auto &rawTimeline = requireArray(required(object, timelineKey));
  if (rawTimeline.size() != timelineKinds().size() ||
      rawTimeline.size() > kMaximumTimelineItems) {
    protocolViolation();
  }
  std::uint64_t previousOrdinal = 0;
  bool first = true;
  for (const JsonValue &rawItem : rawTimeline) {
    const auto &itemObject = requireObject(rawItem);
    requireKeys(itemObject, {
                                QStringLiteral("accessible_label"),
                                QStringLiteral("kind"),
                                QStringLiteral("ordinal"),
                            });
    TimelineItemView item;
    item.ordinal =
        requireInteger(required(itemObject, QStringLiteral("ordinal")), 9'999);
    item.kind = requireString(required(itemObject, QStringLiteral("kind")));
    item.accessibleLabel =
        requireString(required(itemObject, QStringLiteral("accessible_label")));
    const QString expectedKind = timelineKinds().at(
        static_cast<qsizetype>(item.ordinal % timelineKinds().size()));
    if (item.ordinal != static_cast<std::uint64_t>(snapshot.timeline.size()) ||
        (!first && item.ordinal <= previousOrdinal) ||
        item.kind != expectedKind ||
        timelineLabels().value(item.kind) != item.accessibleLabel) {
      protocolViolation();
    }
    first = false;
    previousOrdinal = item.ordinal;
    snapshot.timeline.push_back(std::move(item));
  }

  snapshot.timelineTotal = requireInteger(
      required(object, QStringLiteral("timeline_total")), 10'000);
  if (snapshot.timelineTotal != 10'000) {
    protocolViolation();
  }

  static const QString contributionsKey = QStringLiteral("contributions");
  const auto &rawContributions =
      requireArray(required(object, contributionsKey));
  if (rawContributions.size() != contributionResources().size()) {
    protocolViolation();
  }
  for (qsizetype index = 0; index < rawContributions.size(); ++index) {
    const auto &settingObject = requireObject(rawContributions.at(index));
    requireKeys(settingObject, {
                                   QStringLiteral("enabled"),
                                   QStringLiteral("explanation"),
                                   QStringLiteral("resource"),
                               });
    ContributionView setting;
    setting.resource =
        requireString(required(settingObject, QStringLiteral("resource")));
    setting.enabled =
        requireBoolean(required(settingObject, QStringLiteral("enabled")));
    setting.explanation =
        requireString(required(settingObject, QStringLiteral("explanation")));
    if (setting.resource != contributionResources().at(index) ||
        setting.enabled ||
        setting.explanation !=
            contributionExplanations().value(setting.resource)) {
      protocolViolation();
    }
    snapshot.contributions.push_back(std::move(setting));
  }
  return snapshot;
}

namespace {

[[nodiscard]] qsizetype selectorIndex(const QString &selector) {
  const qsizetype index = roomSelectors().indexOf(selector);
  if (index < 0 || index >= roomTitles().size()) {
    protocolViolation();
  }
  return index;
}

[[nodiscard]] std::uint64_t searchFirstOrdinal(const QString &term) {
  if (term == QStringLiteral("status")) {
    return 0;
  }
  if (term == QStringLiteral("attachment")) {
    return 1;
  }
  if (term == QStringLiteral("retry")) {
    return 2;
  }
  protocolViolation();
}

[[nodiscard]] TimelineItemView decodeTimelineItem(const JsonValue &value,
                                                  const std::uint64_t ordinal) {
  const auto &object = requireObject(value);
  requireKeys(object, {
                          QStringLiteral("accessible_label"),
                          QStringLiteral("kind"),
                          QStringLiteral("ordinal"),
                      });
  TimelineItemView item;
  item.ordinal = requireInteger(required(object, QStringLiteral("ordinal")),
                                kTimelineTotal - 1);
  item.kind = requireString(required(object, QStringLiteral("kind")));
  item.accessibleLabel =
      requireString(required(object, QStringLiteral("accessible_label")));
  const QString expectedKind = timelineKinds().at(static_cast<qsizetype>(
      ordinal % static_cast<std::uint64_t>(timelineKinds().size())));
  if (item.ordinal != ordinal || item.kind != expectedKind ||
      item.accessibleLabel != timelineLabels().value(expectedKind)) {
    protocolViolation();
  }
  return item;
}

} // namespace

SelectedRoomView
decodeSelectedRoomResult(const JsonValue &result, const QString &selector,
                         const std::uint64_t expectedUnreadCount) {
  const qsizetype index = selectorIndex(selector);
  const auto &root = requireObject(result);
  static const QString selectedRoomKey = QStringLiteral("selected_room");
  requireKeys(root, {selectedRoomKey});
  const JsonValue &selectedRoomValue = required(root, selectedRoomKey);
  const auto &object = requireObject(selectedRoomValue);
  requireKeys(object, {
                          QStringLiteral("selector"),
                          QStringLiteral("title"),
                          QStringLiteral("unread_count"),
                      });
  SelectedRoomView selected;
  selected.selector =
      requireString(required(object, QStringLiteral("selector")));
  selected.title = requireString(required(object, QStringLiteral("title")));
  selected.unreadCount = requireInteger(
      required(object, QStringLiteral("unread_count")), kTimelineTotal);
  if (selected.selector != selector ||
      selected.title != roomTitles().at(index) ||
      selected.unreadCount != expectedUnreadCount) {
    protocolViolation();
  }
  return selected;
}

TimelinePageView decodeTimelinePageResult(const JsonValue &result,
                                          const std::uint64_t start,
                                          const std::uint64_t count) {
  if (start >= kTimelineTotal || count == 0 ||
      count > kMaximumTimelinePageItems) {
    protocolViolation();
  }
  const std::uint64_t end = std::min(kTimelineTotal, start + count);
  const auto &root = requireObject(result);
  static const QString pageKey = QStringLiteral("page");
  static const QString itemsKey = QStringLiteral("items");
  requireKeys(root, {pageKey});
  const JsonValue &pageValue = required(root, pageKey);
  const auto &object = requireObject(pageValue);
  requireKeys(object, {
                          QStringLiteral("has_more"),
                          QStringLiteral("items"),
                          QStringLiteral("next_start"),
                          QStringLiteral("total_items"),
                      });
  TimelinePageView page;
  page.hasMore = requireBoolean(required(object, QStringLiteral("has_more")));
  page.nextStart = requireInteger(
      required(object, QStringLiteral("next_start")), kTimelineTotal);
  page.totalItems = requireInteger(
      required(object, QStringLiteral("total_items")), kTimelineTotal);
  const JsonValue &itemsValue = required(object, itemsKey);
  const auto &items = requireArray(itemsValue);
  if (page.hasMore != (end < kTimelineTotal) || page.nextStart != end ||
      page.totalItems != kTimelineTotal ||
      items.size() != static_cast<qsizetype>(end - start)) {
    protocolViolation();
  }
  page.items.reserve(items.size());
  for (qsizetype index = 0; index < items.size(); ++index) {
    page.items.push_back(decodeTimelineItem(
        items.at(index), start + static_cast<std::uint64_t>(index)));
  }
  return page;
}

SearchView decodeSearchResult(const JsonValue &result, const QString &term,
                              const std::uint64_t maximumResults) {
  if (maximumResults == 0 || maximumResults > kMaximumSearchResults) {
    protocolViolation();
  }
  const std::uint64_t firstOrdinal = searchFirstOrdinal(term);
  const auto &root = requireObject(result);
  static const QString searchKey = QStringLiteral("search");
  static const QString itemsKey = QStringLiteral("items");
  requireKeys(root, {searchKey});
  const JsonValue &searchValue = required(root, searchKey);
  const auto &object = requireObject(searchValue);
  requireKeys(object, {QStringLiteral("items"), QStringLiteral("truncated")});
  const JsonValue &itemsValue = required(object, itemsKey);
  const auto &items = requireArray(itemsValue);
  SearchView search;
  search.truncated =
      requireBoolean(required(object, QStringLiteral("truncated")));
  if (!search.truncated ||
      items.size() != static_cast<qsizetype>(maximumResults)) {
    protocolViolation();
  }
  search.items.reserve(items.size());
  for (qsizetype index = 0; index < items.size(); ++index) {
    const std::uint64_t ordinal =
        firstOrdinal + 3 * static_cast<std::uint64_t>(index);
    search.items.push_back(decodeTimelineItem(items.at(index), ordinal));
  }
  return search;
}

UnreadView
decodeUnreadResult(const JsonValue &result,
                   const QVector<std::uint64_t> &expectedUnreadCounts) {
  if (expectedUnreadCounts.size() != roomSelectors().size()) {
    protocolViolation();
  }
  const auto &root = requireObject(result);
  static const QString unreadKey = QStringLiteral("unread");
  static const QString roomsKey = QStringLiteral("rooms");
  requireKeys(root, {unreadKey});
  const JsonValue &unreadValue = required(root, unreadKey);
  const auto &object = requireObject(unreadValue);
  requireKeys(object,
              {QStringLiteral("rooms"), QStringLiteral("total_unread")});
  const JsonValue &roomsValue = required(object, roomsKey);
  const auto &rooms = requireArray(roomsValue);
  if (rooms.size() != roomSelectors().size()) {
    protocolViolation();
  }
  std::uint64_t expectedTotal = 0;
  UnreadView unread;
  unread.rooms.reserve(rooms.size());
  for (qsizetype index = 0; index < rooms.size(); ++index) {
    const auto &room = requireObject(rooms.at(index));
    requireKeys(room,
                {QStringLiteral("selector"), QStringLiteral("unread_count")});
    UnreadRoomView item;
    item.selector = requireString(required(room, QStringLiteral("selector")));
    item.unreadCount = requireInteger(
        required(room, QStringLiteral("unread_count")), kTimelineTotal);
    if (item.selector != roomSelectors().at(index) ||
        item.unreadCount != expectedUnreadCounts.at(index)) {
      protocolViolation();
    }
    expectedTotal += item.unreadCount;
    unread.rooms.push_back(std::move(item));
  }
  unread.totalUnread = requireInteger(
      required(object, QStringLiteral("total_unread")),
      kTimelineTotal * static_cast<std::uint64_t>(roomSelectors().size()));
  if (unread.totalUnread != expectedTotal) {
    protocolViolation();
  }
  return unread;
}

const QString &recoveryWarning() {
  static const QString value = QStringLiteral(
      "Synthetic fixture only: no recovery secret exists or is accepted.");
  return value;
}

const QString &communityTitle() {
  static const QString value = QStringLiteral("Synthetic local community");
  return value;
}

const QVector<QString> &roomTitles() {
  static const QVector<QString> values{
      QStringLiteral("Synthetic general"),
      QStringLiteral("Synthetic accessibility"),
      QStringLiteral("Synthetic diagnostics"),
  };
  return values;
}

const QVector<QString> &roomSelectors() {
  static const QVector<QString> values{
      QStringLiteral("synthetic-general"),
      QStringLiteral("synthetic-accessibility"),
      QStringLiteral("synthetic-diagnostics"),
  };
  return values;
}

const QVector<std::uint64_t> &roomUnreadCounts() {
  static const QVector<std::uint64_t> values{5, 2, 0};
  return values;
}

const QVector<QString> &timelineKinds() {
  static const QVector<QString> values{
      QStringLiteral("status"),
      QStringLiteral("attachment"),
      QStringLiteral("retry_notice"),
  };
  return values;
}

const QMap<QString, QString> &timelineLabels() {
  static const QMap<QString, QString> values{
      {QStringLiteral("attachment"),
       QStringLiteral("Synthetic attachment metadata row")},
      {QStringLiteral("retry_notice"),
       QStringLiteral("Synthetic retry-path announcement row")},
      {QStringLiteral("status"), QStringLiteral("Synthetic local status row")},
  };
  return values;
}

const QVector<QString> &contributionResources() {
  static const QVector<QString> values{
      QStringLiteral("storage"),
      QStringLiteral("bandwidth"),
      QStringLiteral("compute"),
  };
  return values;
}

const QMap<QString, QString> &contributionExplanations() {
  static const QMap<QString, QString> values{
      {QStringLiteral("bandwidth"),
       QStringLiteral(
           "Bandwidth contribution is explanatory only; no relay is opened.")},
      {QStringLiteral("compute"),
       QStringLiteral(
           "Compute contribution is explanatory only; no work is accepted.")},
      {QStringLiteral("storage"),
       QStringLiteral(
           "Storage contribution is explanatory only; no offer is created.")},
  };
  return values;
}

} // namespace Wobbegong
