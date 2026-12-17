#include "protocol.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QTextStream>

#include <algorithm>
#include <functional>

namespace {

using Wobbegong::ClientError;
using Wobbegong::DecodedResponse;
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
  }
}

QByteArray statusObject() {
  return QByteArrayLiteral(
      "{\"experimental_linux_spike\":true,\"local_only\":true,"
      "\"network_io_available\":false,\"platform_supported\":false,"
      "\"stable_projection\":false}");
}

QByteArray envelope(const QByteArray &result, const quint64 requestId = 1) {
  return QByteArrayLiteral(
             "{\"ok\":true,\"protocol\":"
             "\"org.wobbegong.client-core-stdio/v2\",\"request_id\":") +
         QByteArray::number(requestId) + QByteArrayLiteral(",\"result\":") +
         result + QByteArrayLiteral(",\"version\":{\"major\":2,\"minor\":0}}");
}

QByteArray lockedResult(const QByteArray &approval) {
  return QByteArrayLiteral("{\"profile\":{\"approval\":\"") + approval +
         QByteArrayLiteral("\",\"lock_state\":\"locked\",\"recovery_warning\":"
                           "\"Synthetic fixture only: no recovery secret "
                           "exists or is accepted.\"},"
                           "\"status\":") +
         statusObject() + QByteArrayLiteral("}");
}

QByteArray fullResult(
    const QByteArray &approval = QByteArrayLiteral("approved"),
    const QByteArray &timeline = QByteArrayLiteral(
        "[{\"accessible_label\":\"Synthetic local status row\","
        "\"kind\":\"status\",\"ordinal\":0},"
        "{\"accessible_label\":\"Synthetic attachment metadata row\","
        "\"kind\":\"attachment\",\"ordinal\":1},"
        "{\"accessible_label\":\"Synthetic retry-path announcement row\","
        "\"kind\":\"retry_notice\",\"ordinal\":2}]")) {
  return QByteArrayLiteral(
             "{\"community_title\":\"Synthetic local community\","
             "\"contributions\":["
             "{\"enabled\":false,\"explanation\":\"Storage contribution is "
             "explanatory only; no offer is "
             "created.\",\"resource\":\"storage\"},"
             "{\"enabled\":false,\"explanation\":\"Bandwidth contribution is "
             "explanatory only; no relay is "
             "opened.\",\"resource\":\"bandwidth\"},"
             "{\"enabled\":false,\"explanation\":\"Compute contribution is "
             "explanatory only; no work is "
             "accepted.\",\"resource\":\"compute\"}],"
             "\"profile\":{\"approval\":\"") +
         approval +
         QByteArrayLiteral(
             "\",\"lock_state\":\"unlocked\",\"recovery_warning\":"
             "\"Synthetic fixture only: no recovery secret exists or is "
             "accepted.\"},"
             "\"rooms\":[{\"title\":\"Synthetic general\",\"unread_count\":5},"
             "{\"title\":\"Synthetic accessibility\",\"unread_count\":2},"
             "{\"title\":\"Synthetic diagnostics\",\"unread_count\":0}],"
             "\"status\":") +
         statusObject() + QByteArrayLiteral(",\"timeline\":") + timeline +
         QByteArrayLiteral(",\"timeline_total\":10000}");
}

QByteArray timelineItem(const quint64 ordinal) {
  const qsizetype index = static_cast<qsizetype>(ordinal % 3);
  const QByteArray kind = Wobbegong::timelineKinds().at(index).toLatin1();
  const QByteArray label =
      Wobbegong::timelineLabels().value(QString::fromLatin1(kind)).toUtf8();
  return QByteArrayLiteral("{\"accessible_label\":\"") + label +
         QByteArrayLiteral("\",\"kind\":\"") + kind +
         QByteArrayLiteral("\",\"ordinal\":") + QByteArray::number(ordinal) +
         QByteArrayLiteral("}");
}

QByteArray pageResult(const quint64 start, const quint64 count) {
  QByteArray items = QByteArrayLiteral("[");
  for (quint64 offset = 0; offset < count; ++offset) {
    if (offset != 0) {
      items.append(',');
    }
    items.append(timelineItem(start + offset));
  }
  items.append(']');
  const quint64 next = std::min<quint64>(10'000, start + count);
  return QByteArrayLiteral("{\"page\":{\"has_more\":") +
         (next < 10'000 ? QByteArrayLiteral("true")
                        : QByteArrayLiteral("false")) +
         QByteArrayLiteral(",\"items\":") + items +
         QByteArrayLiteral(",\"next_start\":") + QByteArray::number(next) +
         QByteArrayLiteral(",\"total_items\":10000}}");
}

QByteArray searchResult(const quint64 first, const quint64 count) {
  QByteArray items = QByteArrayLiteral("[");
  for (quint64 index = 0; index < count; ++index) {
    if (index != 0) {
      items.append(',');
    }
    items.append(timelineItem(first + 3 * index));
  }
  items.append(']');
  return QByteArrayLiteral("{\"search\":{\"items\":") + items +
         QByteArrayLiteral(",\"truncated\":true}}");
}

void parserTests() {
  const JsonValue parsed = Wobbegong::parseStrictJson(
      QByteArrayLiteral("{\"a\":[true,0,\"ok\\u0021\"]}"));
  check(parsed.type == JsonValue::Type::Object, "valid strict JSON");

  const QVector<QByteArray> invalid{
      QByteArrayLiteral("{\"a\":1,\"a\":2}"),
      QByteArrayLiteral("{\"a\":1,\"\\u0061\":2}"),
      QByteArrayLiteral("{\"a\":1.0}"),
      QByteArrayLiteral("{\"a\":1e2}"),
      QByteArrayLiteral("{\"a\":-1}"),
      QByteArrayLiteral("{\"a\":null}"),
      QByteArrayLiteral("{\"A\":true}"),
      QByteArrayLiteral("{\"a\":\"\\u0000\"}"),
      QByteArrayLiteral("{\"a\":\"\\ud800\"}"),
      QByteArrayLiteral("{\"a\":01}"),
      QByteArrayLiteral("{\"a\":9223372036854775808}"),
      QByteArrayLiteral("{\"a\":tru}"),
  };
  for (qsizetype index = 0; index < invalid.size(); ++index) {
    expectProtocolViolation(
        [payload = invalid.at(index)] {
          static_cast<void>(Wobbegong::parseStrictJson(payload));
        },
        "reject malformed strict JSON");
  }

  QByteArray deep = QByteArrayLiteral("true");
  for (int index = 0; index < 9; ++index) {
    deep = QByteArrayLiteral("[") + deep + QByteArrayLiteral("]");
  }
  expectProtocolViolation(
      [deep] { static_cast<void>(Wobbegong::parseStrictJson(deep)); },
      "reject excess depth");

  QByteArray tooMany = QByteArrayLiteral("[");
  for (int index = 0; index < 129; ++index) {
    if (index != 0) {
      tooMany.append(',');
    }
    tooMany.append("true");
  }
  tooMany.append(']');
  expectProtocolViolation(
      [tooMany] { static_cast<void>(Wobbegong::parseStrictJson(tooMany)); },
      "reject excess collection size");

  const QByteArray oversizedString = QByteArrayLiteral("{\"a\":\"") +
                                     QByteArray(4'097, 'x') +
                                     QByteArrayLiteral("\"}");
  expectProtocolViolation(
      [oversizedString] {
        static_cast<void>(Wobbegong::parseStrictJson(oversizedString));
      },
      "reject oversized string");

  const QByteArray oversizedFrame(Wobbegong::kMaximumFrameBytes + 1, 'x');
  expectProtocolViolation(
      [oversizedFrame] {
        static_cast<void>(Wobbegong::parseStrictJson(oversizedFrame));
      },
      "reject oversized frame");

  QByteArray invalidUtf8{static_cast<char>(0xc3), static_cast<char>(0x28)};
  expectProtocolViolation(
      [invalidUtf8] {
        static_cast<void>(Wobbegong::parseStrictJson(invalidUtf8));
      },
      "reject invalid UTF-8");
}

void envelopeTests() {
  check(Wobbegong::encodeRequest(1, QStringLiteral("get_status")) ==
            QByteArrayLiteral(
                "{\"arguments\":{},\"operation\":\"get_status\",\"protocol\":"
                "\"org.wobbegong.client-core-stdio/v2\",\"request_id\":1,"
                "\"version\":{\"major\":2,\"minor\":0}}"),
        "encode canonical status request");
  check(Wobbegong::encodeRequest(2,
                                 QStringLiteral("verify_contribution_disabled"),
                                 QStringLiteral("storage")) ==
            QByteArrayLiteral(
                "{\"arguments\":{\"resource\":\"storage\"},\"operation\":"
                "\"verify_contribution_disabled\",\"protocol\":"
                "\"org.wobbegong.client-core-stdio/v2\",\"request_id\":2,"
                "\"version\":{\"major\":2,\"minor\":0}}"),
        "encode canonical contribution request");
  check(Wobbegong::encodeSelectRoomRequest(
            3, QStringLiteral("synthetic-general")) ==
            QByteArrayLiteral(
                "{\"arguments\":{\"room\":\"synthetic-general\"},"
                "\"operation\":\"select_room\",\"protocol\":"
                "\"org.wobbegong.client-core-stdio/v2\",\"request_id\":3,"
                "\"version\":{\"major\":2,\"minor\":0}}"),
        "encode canonical room selection request");
  check(Wobbegong::encodeTimelinePageRequest(4, 64, 64) ==
            QByteArrayLiteral(
                "{\"arguments\":{\"count\":64,\"start\":64},"
                "\"operation\":\"timeline_page\",\"protocol\":"
                "\"org.wobbegong.client-core-stdio/v2\",\"request_id\":4,"
                "\"version\":{\"major\":2,\"minor\":0}}"),
        "encode canonical bounded page request");
  check(
      Wobbegong::encodeSearchRoomRequest(5, QStringLiteral("attachment"), 20) ==
          QByteArrayLiteral(
              "{\"arguments\":{\"maximum_results\":20,"
              "\"term\":\"attachment\"},\"operation\":\"search_room\","
              "\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
              "\"request_id\":5,\"version\":{\"major\":2,\"minor\":0}}"),
      "encode canonical closed search request");
  check(Wobbegong::encodeRequest(6, QStringLiteral("mark_room_read")) ==
            QByteArrayLiteral(
                "{\"arguments\":{},\"operation\":\"mark_room_read\","
                "\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
                "\"request_id\":6,\"version\":{\"major\":2,\"minor\":0}}"),
        "encode canonical mark-read request");

  const QVector<std::function<void()>> invalidRequests{
      [] {
        static_cast<void>(
            Wobbegong::encodeSelectRoomRequest(1, QStringLiteral("general")));
      },
      [] { static_cast<void>(Wobbegong::encodeTimelinePageRequest(1, 0, 0)); },
      [] { static_cast<void>(Wobbegong::encodeTimelinePageRequest(1, 0, 65)); },
      [] {
        static_cast<void>(Wobbegong::encodeTimelinePageRequest(1, 10'000, 1));
      },
      [] {
        static_cast<void>(
            Wobbegong::encodeSearchRoomRequest(1, QStringLiteral("body"), 1));
      },
      [] {
        static_cast<void>(Wobbegong::encodeSearchRoomRequest(
            1, QStringLiteral("status"), 21));
      },
  };
  for (const auto &request : invalidRequests) {
    expectProtocolViolation(request, "reject open or out-of-range v2 request");
  }
  const DecodedResponse response = Wobbegong::decodeResponse(
      envelope(QByteArrayLiteral("{\"status\":") + statusObject() +
               QByteArrayLiteral("}")),
      1, QStringLiteral("get_status"));
  check(Wobbegong::decodeStatusResult(response.result)
            .isExactExperimentalStatus(),
        "decode exact status envelope");

  expectProtocolViolation(
      [] {
        static_cast<void>(Wobbegong::decodeResponse(
            QByteArrayLiteral(
                "{\"ok\":true,\"ok\":true,\"protocol\":"
                "\"org.wobbegong.client-core-stdio/v2\",\"request_id\":1,"
                "\"result\":{},\"version\":{\"major\":2,\"minor\":0}}"),
            1, QStringLiteral("get_status")));
      },
      "reject duplicate envelope key");
  expectProtocolViolation(
      [] {
        static_cast<void>(
            Wobbegong::decodeResponse(envelope(QByteArrayLiteral("{}"), 2), 1,
                                      QStringLiteral("get_status")));
      },
      "reject response ID mismatch");
  expectProtocolViolation(
      [] {
        QByteArray unexpected = envelope(QByteArrayLiteral("{}"));
        unexpected.replace("\"result\":{}",
                           "\"result\":{},\"unexpected\":true");
        static_cast<void>(Wobbegong::decodeResponse(
            unexpected, 1, QStringLiteral("get_status")));
      },
      "reject unknown envelope key");

  const QByteArray exactMoratorium = QByteArrayLiteral(
      "{\"error\":{\"code\":\"MoratoriumActive\",\"moratorium\":\"both\"},"
      "\"ok\":false,\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
      "\"request_id\":1,\"version\":{\"major\":2,\"minor\":0}}");
  try {
    static_cast<void>(Wobbegong::decodeResponse(
        exactMoratorium, 1, QStringLiteral("verify_contribution_disabled")));
    check(false, "decode exact moratorium denial");
  } catch (const ClientError &error) {
    check(error.code() == QStringLiteral("MoratoriumActive") &&
              !error.terminal(),
          "decode exact moratorium denial");
  }

  QByteArray wrongMoratorium = exactMoratorium;
  wrongMoratorium.replace("\"both\"", "\"economic\"");
  expectProtocolViolation(
      [wrongMoratorium] {
        static_cast<void>(Wobbegong::decodeResponse(
            wrongMoratorium, 1,
            QStringLiteral("verify_contribution_disabled")));
      },
      "reject weakened moratorium denial");
}

void snapshotTests() {
  const auto created = Wobbegong::decodeSnapshotResult(
      Wobbegong::decodeResponse(
          envelope(lockedResult(QByteArrayLiteral("pending"))), 1,
          QStringLiteral("create_profile"))
          .result,
      QStringLiteral("create_profile"));
  check(created.profile.locked() && !created.containsProjectedContent(),
        "decode content-free created profile");

  const auto unlocked = Wobbegong::decodeSnapshotResult(
      Wobbegong::decodeResponse(envelope(fullResult()), 1,
                                QStringLiteral("unlock_profile"))
          .result,
      QStringLiteral("unlock_profile"));
  check(!unlocked.profile.locked() && unlocked.timeline.size() == 3,
        "decode exact unlocked projection");

  QByteArray persistedUnread = fullResult();
  persistedUnread.replace("\"Synthetic general\",\"unread_count\":5",
                          "\"Synthetic general\",\"unread_count\":0");
  const auto reunlocked = Wobbegong::decodeSnapshotResult(
      Wobbegong::decodeResponse(envelope(persistedUnread), 1,
                                QStringLiteral("unlock_profile"))
          .result,
      QStringLiteral("unlock_profile"), QVector<std::uint64_t>{0, 2, 0});
  check(!reunlocked.profile.locked() &&
            reunlocked.rooms.constFirst().unreadCount == 0,
        "decode re-unlock with persisted unread state");

  expectProtocolViolation(
      [] {
        const JsonValue result =
            Wobbegong::decodeResponse(
                envelope(lockedResult(QByteArrayLiteral("approved"))), 1,
                QStringLiteral("create_profile"))
                .result;
        static_cast<void>(Wobbegong::decodeSnapshotResult(
            result, QStringLiteral("create_profile")));
      },
      "reject wrong create-profile success state");
  expectProtocolViolation(
      [] {
        const JsonValue result =
            Wobbegong::decodeResponse(
                envelope(lockedResult(QByteArrayLiteral("approved"))), 1,
                QStringLiteral("unlock_profile"))
                .result;
        static_cast<void>(Wobbegong::decodeSnapshotResult(
            result, QStringLiteral("unlock_profile")));
      },
      "reject locked unlock-profile success state");
  expectProtocolViolation(
      [] {
        const JsonValue result =
            Wobbegong::decodeResponse(
                envelope(fullResult(QByteArrayLiteral("pending"))), 1,
                QStringLiteral("unlock_profile"))
                .result;
        static_cast<void>(Wobbegong::decodeSnapshotResult(
            result, QStringLiteral("unlock_profile")));
      },
      "reject impossible unlocked/pending state");

  const QByteArray twoRows = QByteArrayLiteral(
      "[{\"accessible_label\":\"Synthetic local status row\","
      "\"kind\":\"status\",\"ordinal\":0},"
      "{\"accessible_label\":\"Synthetic attachment metadata row\","
      "\"kind\":\"attachment\",\"ordinal\":1}]");
  expectProtocolViolation(
      [twoRows] {
        const JsonValue result =
            Wobbegong::decodeResponse(
                envelope(fullResult(QByteArrayLiteral("approved"), twoRows)), 1,
                QStringLiteral("unlock_profile"))
                .result;
        static_cast<void>(Wobbegong::decodeSnapshotResult(
            result, QStringLiteral("unlock_profile")));
      },
      "reject truncated timeline projection");

  const QByteArray wrongOrdinal = QByteArrayLiteral(
      "[{\"accessible_label\":\"Synthetic local status row\","
      "\"kind\":\"status\",\"ordinal\":0},"
      "{\"accessible_label\":\"Synthetic attachment metadata row\","
      "\"kind\":\"attachment\",\"ordinal\":1},"
      "{\"accessible_label\":\"Synthetic local status row\","
      "\"kind\":\"status\",\"ordinal\":3}]");
  expectProtocolViolation(
      [wrongOrdinal] {
        const JsonValue result =
            Wobbegong::decodeResponse(
                envelope(
                    fullResult(QByteArrayLiteral("approved"), wrongOrdinal)),
                1, QStringLiteral("unlock_profile"))
                .result;
        static_cast<void>(Wobbegong::decodeSnapshotResult(
            result, QStringLiteral("unlock_profile")));
      },
      "reject noncanonical timeline ordinal");
}

void roomBrowsingTests() {
  const QByteArray selectedResult = QByteArrayLiteral(
      "{\"selected_room\":{\"selector\":\"synthetic-general\","
      "\"title\":\"Synthetic general\",\"unread_count\":5}}");
  const auto selected = Wobbegong::decodeSelectedRoomResult(
      Wobbegong::decodeResponse(envelope(selectedResult), 1,
                                QStringLiteral("select_room"))
          .result,
      QStringLiteral("synthetic-general"), 5);
  check(selected.selector == QStringLiteral("synthetic-general") &&
            selected.title == QStringLiteral("Synthetic general") &&
            selected.unreadCount == 5,
        "decode exact selected room");

  const auto firstPage = Wobbegong::decodeTimelinePageResult(
      Wobbegong::decodeResponse(envelope(pageResult(0, 64)), 1,
                                QStringLiteral("timeline_page"))
          .result,
      0, 64);
  check(firstPage.items.size() == 64 &&
            firstPage.items.constFirst().ordinal == 0 &&
            firstPage.items.constLast().ordinal == 63 && firstPage.hasMore &&
            firstPage.nextStart == 64 && firstPage.totalItems == 10'000,
        "decode exact 64-row first page");

  const auto terminalPage = Wobbegong::decodeTimelinePageResult(
      Wobbegong::decodeResponse(envelope(pageResult(9'999, 1)), 1,
                                QStringLiteral("timeline_page"))
          .result,
      9'999, 64);
  check(terminalPage.items.size() == 1 && !terminalPage.hasMore &&
            terminalPage.nextStart == 10'000,
        "decode bounded terminal page without null");

  const auto search = Wobbegong::decodeSearchResult(
      Wobbegong::decodeResponse(envelope(searchResult(1, 20)), 1,
                                QStringLiteral("search_room"))
          .result,
      QStringLiteral("attachment"), 20);
  check(search.items.size() == 20 && search.truncated &&
            search.items.constFirst().ordinal == 1 &&
            search.items.constLast().ordinal == 58,
        "decode exact closed search projection");

  const QByteArray unreadResult = QByteArrayLiteral(
      "{\"unread\":{\"rooms\":["
      "{\"selector\":\"synthetic-general\",\"unread_count\":0},"
      "{\"selector\":\"synthetic-accessibility\",\"unread_count\":2},"
      "{\"selector\":\"synthetic-diagnostics\",\"unread_count\":0}],"
      "\"total_unread\":2}}");
  const auto unread = Wobbegong::decodeUnreadResult(
      Wobbegong::decodeResponse(envelope(unreadResult), 1,
                                QStringLiteral("mark_room_read"))
          .result,
      QVector<std::uint64_t>{0, 2, 0});
  check(unread.rooms.size() == 3 &&
            unread.rooms.constFirst().unreadCount == 0 &&
            unread.totalUnread == 2,
        "decode exact unread projection");

  QByteArray wrongPage = envelope(pageResult(0, 64));
  wrongPage.replace("\"next_start\":64", "\"next_start\":65");
  expectProtocolViolation(
      [wrongPage] {
        const JsonValue result =
            Wobbegong::decodeResponse(wrongPage, 1,
                                      QStringLiteral("timeline_page"))
                .result;
        static_cast<void>(Wobbegong::decodeTimelinePageResult(result, 0, 64));
      },
      "reject page cursor drift");

  QByteArray wrongSearch = envelope(searchResult(1, 20));
  wrongSearch.replace("\"truncated\":true", "\"truncated\":false");
  expectProtocolViolation(
      [wrongSearch] {
        const JsonValue result =
            Wobbegong::decodeResponse(wrongSearch, 1,
                                      QStringLiteral("search_room"))
                .result;
        static_cast<void>(Wobbegong::decodeSearchResult(
            result, QStringLiteral("attachment"), 20));
      },
      "reject search truncation drift");

  const QByteArray profileLocked = QByteArrayLiteral(
      "{\"error\":{\"code\":\"ProfileLocked\"},\"ok\":false,"
      "\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
      "\"request_id\":1,\"version\":{\"major\":2,\"minor\":0}}");
  try {
    static_cast<void>(Wobbegong::decodeResponse(
        profileLocked, 1, QStringLiteral("timeline_page")));
    check(false, "decode post-lock ProfileLocked denial");
  } catch (const ClientError &error) {
    check(error.code() == QStringLiteral("ProfileLocked") && !error.terminal(),
          "decode post-lock ProfileLocked denial");
  }

  const QByteArray selectionRequired = QByteArrayLiteral(
      "{\"error\":{\"code\":\"RoomSelectionRequired\"},\"ok\":false,"
      "\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
      "\"request_id\":1,\"version\":{\"major\":2,\"minor\":0}}");
  try {
    static_cast<void>(Wobbegong::decodeResponse(selectionRequired, 1,
                                                QStringLiteral("search_room")));
    check(false, "decode room-selection requirement");
  } catch (const ClientError &error) {
    check(error.code() == QStringLiteral("RoomSelectionRequired") &&
              !error.terminal(),
          "decode room-selection requirement");
  }
}

} // namespace

int main(int argc, char *argv[]) {
  QCoreApplication application(argc, argv);
  parserTests();
  envelopeTests();
  snapshotTests();
  roomBrowsingTests();
  if (failures == 0) {
    QTextStream(stdout)
        << "{\"passed\":true,\"suite\":\"qt6-strict-protocol\"}\n";
  }
  return failures == 0 ? 0 : 1;
}
