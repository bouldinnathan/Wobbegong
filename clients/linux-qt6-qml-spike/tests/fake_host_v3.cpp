#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

namespace {

constexpr std::size_t kMaximumFrameBytes = 64 * 1024;
constexpr int kFirstUnexpectedDescriptor = 3;
constexpr int kLastCheckedDescriptor = 1'024;
constexpr std::string_view kProtocol = "org.wobbegong.client-core-stdio/v3";

[[nodiscard]] bool writeAll(const int descriptor, const void *data,
                            std::size_t size) {
  const auto *next = static_cast<const char *>(data);
  while (size != 0) {
    const ssize_t written = ::write(descriptor, next, size);
    if (written < 0 && errno == EINTR) {
      continue;
    }
    if (written <= 0) {
      return false;
    }
    next += written;
    size -= static_cast<std::size_t>(written);
  }
  return true;
}

[[nodiscard]] bool readAll(const int descriptor, void *data, std::size_t size) {
  auto *next = static_cast<char *>(data);
  while (size != 0) {
    const ssize_t received = ::read(descriptor, next, size);
    if (received < 0 && errno == EINTR) {
      continue;
    }
    if (received <= 0) {
      return false;
    }
    next += received;
    size -= static_cast<std::size_t>(received);
  }
  return true;
}

[[nodiscard]] bool environmentIsExact() {
  bool sawLang = false;
  bool sawLocale = false;
  std::size_t count = 0;
  for (char **entry = environ; entry != nullptr && *entry != nullptr; ++entry) {
    ++count;
    const std::string_view value(*entry);
    if (value == "LANG=C.UTF-8") {
      sawLang = true;
    } else if (value == "LC_ALL=C.UTF-8") {
      sawLocale = true;
    } else {
      return false;
    }
  }
  return count == 2 && sawLang && sawLocale;
}

[[nodiscard]] bool descriptorsAreExact() {
  struct stat input{};
  struct stat output{};
  struct stat image{};
  if (::fstat(STDIN_FILENO, &input) != 0 ||
      ::fstat(STDOUT_FILENO, &output) != 0 ||
      ::fstat(STDERR_FILENO, &image) != 0 || !S_ISFIFO(input.st_mode) ||
      !S_ISFIFO(output.st_mode) || !S_ISREG(image.st_mode) ||
      (image.st_mode & 0777) != 0500) {
    return false;
  }
  constexpr int requiredSeals =
      F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_EXEC;
  const int seals = ::fcntl(STDERR_FILENO, F_GET_SEALS);
  if (seals < 0 || (seals & requiredSeals) != requiredSeals) {
    return false;
  }
  for (int descriptor = kFirstUnexpectedDescriptor;
       descriptor <= kLastCheckedDescriptor; ++descriptor) {
    errno = 0;
    if (::fcntl(descriptor, F_GETFD) != -1 || errno != EBADF) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool boundaryIsExact(const int argc, char *argv[]) {
  std::array<char, 2> directory{};
  struct rlimit coreLimit{};
  return argc == 2 && argv != nullptr && argv[1] != nullptr &&
         std::string_view(argv[1]) == "--stdio-protocol-v3" &&
         ::getcwd(directory.data(), directory.size()) != nullptr &&
         std::string_view(directory.data()) == "/" && environmentIsExact() &&
         ::getsid(0) == ::getpid() && ::getpgrp() == ::getpid() &&
         ::getuid() == ::geteuid() && ::getgid() == ::getegid() &&
         ::getrlimit(RLIMIT_CORE, &coreLimit) == 0 && coreLimit.rlim_cur == 0 &&
         descriptorsAreExact();
}

[[nodiscard]] std::string request(const std::string_view operation,
                                  const std::string_view arguments = "{}",
                                  const std::uint64_t requestId = 1) {
  return std::string("{\"arguments\":") + std::string(arguments) +
         ",\"operation\":\"" + std::string(operation) + "\",\"protocol\":\"" +
         std::string(kProtocol) +
         "\",\"request_id\":" + std::to_string(requestId) +
         ",\"version\":{\"major\":3,\"minor\":0}}";
}

[[nodiscard]] std::string success(const std::string_view result,
                                  const std::uint64_t requestId = 1) {
  return std::string("{\"ok\":true,\"protocol\":\"") + std::string(kProtocol) +
         "\",\"request_id\":" + std::to_string(requestId) +
         ",\"result\":" + std::string(result) +
         ",\"version\":{\"major\":3,\"minor\":0}}";
}

[[nodiscard]] std::string error(const std::string_view code,
                                const std::uint64_t requestId = 1) {
  return std::string("{\"error\":{\"code\":\"") + std::string(code) +
         "\"},\"ok\":false,\"protocol\":\"" + std::string(kProtocol) +
         "\",\"request_id\":" + std::to_string(requestId) +
         ",\"version\":{\"major\":3,\"minor\":0}}";
}

[[nodiscard]] bool readFramePayload(std::string &payload) {
  std::array<unsigned char, 4> header{};
  if (!readAll(STDIN_FILENO, header.data(), header.size())) {
    return false;
  }
  const std::uint32_t length = (static_cast<std::uint32_t>(header[0]) << 24U) |
                               (static_cast<std::uint32_t>(header[1]) << 16U) |
                               (static_cast<std::uint32_t>(header[2]) << 8U) |
                               static_cast<std::uint32_t>(header[3]);
  if (length == 0 || length > kMaximumFrameBytes) {
    return false;
  }
  payload.assign(length, '\0');
  return readAll(STDIN_FILENO, payload.data(), payload.size());
}

[[nodiscard]] bool writeFrame(const std::string_view payload,
                              const bool trailingByte = false) {
  const auto size = static_cast<std::uint32_t>(payload.size());
  const std::array<unsigned char, 4> header{
      static_cast<unsigned char>((size >> 24U) & 0xffU),
      static_cast<unsigned char>((size >> 16U) & 0xffU),
      static_cast<unsigned char>((size >> 8U) & 0xffU),
      static_cast<unsigned char>(size & 0xffU),
  };
  const char trailing = 'x';
  std::array<struct iovec, 3> vectors{{
      {const_cast<unsigned char *>(header.data()), header.size()},
      {const_cast<char *>(payload.data()), payload.size()},
      {const_cast<char *>(&trailing), trailingByte ? 1U : 0U},
  }};
  std::size_t expected = header.size() + payload.size();
  if (trailingByte) {
    ++expected;
  }
  ssize_t written = -1;
  do {
    written = ::writev(STDOUT_FILENO, vectors.data(), vectors.size());
  } while (written < 0 && errno == EINTR);
  return written >= 0 && static_cast<std::size_t>(written) == expected;
}

[[nodiscard]] bool writeImageQueued(const std::uint64_t requestId) {
  return writeFrame(
      success("{\"attachment\":{\"declared_size_bytes\":32768,"
              "\"display_name\":\"synthetic-image-metadata.bin\","
              "\"kind\":\"synthetic-image-metadata\",\"media_type\":\"image\","
              "\"state\":{\"status\":\"queued\"}}}",
              requestId));
}

[[nodiscard]] bool writeDocumentState(const std::string_view state,
                                      const std::uint64_t requestId) {
  const std::string result =
      std::string("{\"attachment\":{\"declared_size_bytes\":65536,") +
      "\"display_name\":\"synthetic-document-metadata.bin\","
      "\"kind\":\"synthetic-document-metadata\","
      "\"media_type\":\"document\",\"state\":" +
      std::string(state) + "}}";
  return writeFrame(success(result, requestId));
}

[[nodiscard]] bool writeExactStatus(const std::uint64_t requestId) {
  return writeFrame(
      success("{\"status\":{\"experimental_linux_spike\":true,"
              "\"local_only\":true,\"network_io_available\":false,"
              "\"platform_supported\":false,\"stable_projection\":false}}",
              requestId));
}

[[nodiscard]] bool writeUnlockedSnapshot(const std::uint64_t requestId) {
  return writeFrame(success(
      "{\"community_title\":\"Synthetic local community\","
      "\"contributions\":[{\"enabled\":false,\"explanation\":"
      "\"Storage contribution is explanatory only; no offer is created.\","
      "\"resource\":\"storage\"},{\"enabled\":false,\"explanation\":"
      "\"Bandwidth contribution is explanatory only; no relay is opened.\","
      "\"resource\":\"bandwidth\"},{\"enabled\":false,\"explanation\":"
      "\"Compute contribution is explanatory only; no work is accepted.\","
      "\"resource\":\"compute\"}],\"profile\":{"
      "\"approval\":\"approved\",\"lock_state\":\"unlocked\","
      "\"recovery_warning\":\"Synthetic fixture only: no recovery secret "
      "exists or is accepted.\"},\"rooms\":[{\"title\":"
      "\"Synthetic general\",\"unread_count\":5},{\"title\":"
      "\"Synthetic accessibility\",\"unread_count\":2},{\"title\":"
      "\"Synthetic diagnostics\",\"unread_count\":0}],\"status\":{"
      "\"experimental_linux_spike\":true,\"local_only\":true,"
      "\"network_io_available\":false,\"platform_supported\":false,"
      "\"stable_projection\":false},\"timeline\":[{"
      "\"accessible_label\":\"Synthetic local status row\","
      "\"kind\":\"status\",\"ordinal\":0},{\"accessible_label\":"
      "\"Synthetic attachment metadata row\",\"kind\":\"attachment\","
      "\"ordinal\":1},{\"accessible_label\":"
      "\"Synthetic retry-path announcement row\","
      "\"kind\":\"retry_notice\",\"ordinal\":2}],"
      "\"timeline_total\":10000}",
      requestId));
}

[[nodiscard]] bool writeLockedSnapshot(const std::string_view approval,
                                       const std::uint64_t requestId) {
  const std::string result =
      std::string("{\"profile\":{\"approval\":\"") + std::string(approval) +
      "\",\"lock_state\":\"locked\",\"recovery_warning\":"
      "\"Synthetic fixture only: no recovery secret exists or is "
      "accepted.\"},\"status\":{\"experimental_linux_spike\":true,"
      "\"local_only\":true,\"network_io_available\":false,"
      "\"platform_supported\":false,\"stable_projection\":false}}";
  return writeFrame(success(result, requestId));
}

[[nodiscard]] int
handleDiagnosticsSequence(const std::uint64_t selectionRequestId) {
  if (!writeFrame(
          success("{\"selected_room\":{\"selector\":\"synthetic-diagnostics\","
                  "\"title\":\"Synthetic diagnostics\",\"unread_count\":0}}",
                  selectionRequestId))) {
    return 68;
  }
  const std::uint64_t secondRequestId = selectionRequestId + 1;
  const std::uint64_t thirdRequestId = selectionRequestId + 2;

  std::string second;
  if (!readFramePayload(second)) {
    return 68;
  }

  if (second == request("retry_attachment", "{}", secondRequestId)) {
    return writeFrame(error("CapacityExceeded", secondRequestId)) ? 0 : 68;
  }

  if (second == request("start_attachment",
                        "{\"attachment\":\"synthetic-image-metadata\","
                        "\"completion\":\"succeed\"}",
                        secondRequestId)) {
    if (!writeImageQueued(secondRequestId)) {
      return 68;
    }
    std::string third;
    if (!readFramePayload(third)) {
      return 68;
    }
    if (third == request("retry_attachment", "{}", thirdRequestId)) {
      return writeFrame(error("CapacityExceeded", thirdRequestId)) ? 0 : 68;
    }
    if (third == request("start_attachment",
                         "{\"attachment\":\"synthetic-document-metadata\","
                         "\"completion\":\"retryable-failure\"}",
                         thirdRequestId)) {
      return writeFrame(error("CapacityExceeded", thirdRequestId)) ? 0 : 68;
    }
    if (third == request("start_attachment",
                         "{\"attachment\":\"synthetic-document-metadata\","
                         "\"completion\":\"succeed\"}",
                         thirdRequestId)) {
      return writeDocumentState("{\"status\":\"queued\"}", thirdRequestId) ? 0
                                                                           : 68;
    }
    return 68;
  }

  if (second == request("start_attachment",
                        "{\"attachment\":\"synthetic-document-metadata\","
                        "\"completion\":\"succeed\"}",
                        secondRequestId)) {
    if (!writeFrame(error("CapacityExceeded", secondRequestId))) {
      return 68;
    }
    std::string third;
    if (!readFramePayload(third) ||
        third != request("start_attachment",
                         "{\"attachment\":\"synthetic-image-metadata\","
                         "\"completion\":\"succeed\"}",
                         thirdRequestId)) {
      return 68;
    }
    return writeImageQueued(thirdRequestId) ? 0 : 68;
  }

  if (second == request("start_attachment",
                        "{\"attachment\":\"synthetic-document-metadata\","
                        "\"completion\":\"retryable-failure\"}",
                        secondRequestId)) {
    if (!writeDocumentState("{\"status\":\"queued\"}", secondRequestId)) {
      return 68;
    }
    constexpr std::array<std::string_view, 4> states{
        "{\"progress_basis_points\":2500,\"status\":\"in-progress\"}",
        "{\"progress_basis_points\":5000,\"status\":\"in-progress\"}",
        "{\"progress_basis_points\":7500,\"status\":\"in-progress\"}",
        "{\"code\":\"synthetic-transient\",\"retryable\":true,"
        "\"status\":\"failed\"}",
    };
    const std::uint64_t firstAdvanceId = thirdRequestId;
    const std::uint64_t lastAdvanceId = firstAdvanceId + states.size() - 1;
    for (std::uint64_t requestId = firstAdvanceId; requestId <= lastAdvanceId;
         ++requestId) {
      std::string advance;
      if (!readFramePayload(advance) ||
          advance != request("advance_attachment", "{}", requestId) ||
          !writeDocumentState(states.at(requestId - firstAdvanceId),
                              requestId)) {
        return 68;
      }
    }
    const std::uint64_t firstRetryId = lastAdvanceId + 1;
    const std::uint64_t secondRetryId = firstRetryId + 1;
    std::string firstRetry;
    if (!readFramePayload(firstRetry) ||
        firstRetry != request("retry_attachment", "{}", firstRetryId) ||
        !writeFrame(error("CapacityExceeded", firstRetryId))) {
      return 68;
    }
    std::string secondRetry;
    if (!readFramePayload(secondRetry) ||
        secondRetry != request("retry_attachment", "{}", secondRetryId)) {
      return 68;
    }
    return writeDocumentState("{\"status\":\"queued\"}", secondRetryId) ? 0
                                                                        : 68;
  }

  return 68;
}

[[nodiscard]] int handleStatusSequence() {
  if (!writeExactStatus(1)) {
    return 68;
  }
  std::string second;
  if (!readFramePayload(second)) {
    return 0;
  }
  if (second != request("create_profile", "{}", 2) ||
      !writeLockedSnapshot("pending", 2)) {
    return 68;
  }
  std::string third;
  if (!readFramePayload(third)) {
    return 0;
  }
  if (third != request("approve_second_device", "{}", 3) ||
      !writeLockedSnapshot("approved", 3)) {
    return 68;
  }
  std::string fourth;
  if (!readFramePayload(fourth)) {
    return 0;
  }
  if (fourth != request("unlock_profile", "{}", 4) ||
      !writeUnlockedSnapshot(4)) {
    return 68;
  }
  std::string fifth;
  if (!readFramePayload(fifth)) {
    return 0;
  }
  if (fifth ==
      request("select_room", "{\"room\":\"synthetic-diagnostics\"}", 5)) {
    return handleDiagnosticsSequence(5);
  }
  if (fifth == request("select_room", "{\"room\":\"synthetic-general\"}", 5)) {
    return writeFrame(success("{\"selected_room\":{\"selector\":"
                              "\"synthetic-general\",\"title\":"
                              "\"Synthetic general\",\"unread_count\":4}}",
                              5))
               ? 0
               : 68;
  }
  if (fifth == request("timeline_page", "{\"count\":1,\"start\":0}", 5)) {
    return writeFrame(
               success("{\"page\":{\"has_more\":true,\"items\":[{"
                       "\"accessible_label\":\"Synthetic local status row\","
                       "\"kind\":\"status\",\"ordinal\":0}],\"next_start\":1,"
                       "\"total_items\":10000}}",
                       5))
               ? 0
               : 68;
  }
  if (fifth == request("search_room",
                       "{\"maximum_results\":1,\"term\":\"status\"}", 5)) {
    return writeFrame(
               success("{\"search\":{\"items\":[{\"accessible_label\":"
                       "\"Synthetic local status row\",\"kind\":\"status\","
                       "\"ordinal\":0}],\"truncated\":true}}",
                       5))
               ? 0
               : 68;
  }
  if (fifth == request("composer_preview",
                       "{\"attachments\":[\"synthetic-image-metadata\","
                       "\"synthetic-document-metadata\"],"
                       "\"template\":\"accessibility-check\"}",
                       5)) {
    return writeFrame(success("{\"composer\":{\"attachments\":[],"
                              "\"room\":\"synthetic-general\","
                              "\"template\":\"accessibility-check\"}}",
                              5))
               ? 0
               : 68;
  }
  if (fifth == request("start_attachment",
                       "{\"attachment\":\"synthetic-image-metadata\","
                       "\"completion\":\"succeed\"}",
                       5)) {
    return writeImageQueued(5) ? 0 : 68;
  }
  if (fifth == request("get_attachment", "{}", 5)) {
    return writeFrame(
               success("{\"attachment\":{\"declared_size_bytes\":65536,"
                       "\"display_name\":\"synthetic-document-metadata.bin\","
                       "\"kind\":\"synthetic-document-metadata\","
                       "\"media_type\":\"document\","
                       "\"state\":{\"status\":\"ready\"}}}",
                       5))
               ? 0
               : 68;
  }
  if (fifth == request("retry_attachment", "{}", 5)) {
    return writeFrame(error("CapacityExceeded", 5)) ? 0 : 68;
  }
  return 68;
}

[[noreturn]] void waitUntilKilled() {
  static_cast<void>(::signal(SIGTERM, SIG_IGN));
  static_cast<void>(::alarm(10));
  for (;;) {
    static_cast<void>(::pause());
  }
}

[[noreturn]] void leaveUncontainedDescendant() {
  std::array<int, 2> ready{-1, -1};
  if (::pipe2(ready.data(), O_CLOEXEC) != 0) {
    std::_Exit(70);
  }
  const pid_t descendant = ::fork();
  if (descendant < 0) {
    std::_Exit(71);
  }
  if (descendant == 0) {
    static_cast<void>(::close(ready[0]));
    const char prepared = '1';
    static_cast<void>(writeAll(ready[1], &prepared, 1));
    static_cast<void>(::close(ready[1]));
    static_cast<void>(::close(STDIN_FILENO));
    static_cast<void>(::close(STDOUT_FILENO));
    static_cast<void>(::close(STDERR_FILENO));
    struct timespec remaining{0, 300'000'000};
    while (::nanosleep(&remaining, &remaining) != 0 && errno == EINTR) {
    }
    std::_Exit(0);
  }
  static_cast<void>(::close(ready[1]));
  char prepared = 0;
  const bool childReady = readAll(ready[0], &prepared, 1) && prepared == '1';
  static_cast<void>(::close(ready[0]));
  std::_Exit(childReady ? 0 : 72);
}

} // namespace

int main(const int argc, char *argv[]) {
  if (!boundaryIsExact(argc, argv)) {
    return 64;
  }
  std::array<unsigned char, 4> header{};
  if (!readAll(STDIN_FILENO, header.data(), header.size())) {
    return 65;
  }
  const std::uint32_t length = (static_cast<std::uint32_t>(header[0]) << 24U) |
                               (static_cast<std::uint32_t>(header[1]) << 16U) |
                               (static_cast<std::uint32_t>(header[2]) << 8U) |
                               static_cast<std::uint32_t>(header[3]);
  if (length == 0 || length > kMaximumFrameBytes) {
    return 66;
  }
  std::string payload(length, '\0');
  if (!readAll(STDIN_FILENO, payload.data(), payload.size())) {
    return 67;
  }

  if (payload == request("get_status")) {
    return handleStatusSequence();
  }
  if (payload ==
      request("select_room", "{\"room\":\"synthetic-accessibility\"}")) {
    return writeFrame(error("ProfileLocked")) ? 0 : 68;
  }
  if (payload == request("select_room", "{\"room\":\"synthetic-general\"}")) {
    return writeFrame(
               success("{\"selected_room\":{\"selector\":\"synthetic-general\","
                       "\"title\":\"Synthetic general\",\"unread_count\":4}}"))
               ? 0
               : 68;
  }
  if (payload ==
      request("select_room", "{\"room\":\"synthetic-diagnostics\"}")) {
    return handleDiagnosticsSequence(1);
  }
  if (payload == request("retry_attachment")) {
    return writeFrame(error("CapacityExceeded")) ? 0 : 68;
  }
  if (payload == request("timeline_page", "{\"count\":1,\"start\":0}")) {
    return writeFrame(
               success("{\"page\":{\"has_more\":true,\"items\":[{"
                       "\"accessible_label\":\"Synthetic local status row\","
                       "\"kind\":\"status\",\"ordinal\":0}],\"next_start\":1,"
                       "\"total_items\":10000}}"))
               ? 0
               : 68;
  }
  if (payload ==
      request("search_room", "{\"maximum_results\":1,\"term\":\"status\"}")) {
    return writeFrame(
               success("{\"search\":{\"items\":[{\"accessible_label\":"
                       "\"Synthetic local status row\",\"kind\":\"status\","
                       "\"ordinal\":0}],\"truncated\":true}}"))
               ? 0
               : 68;
  }
  if (payload == request("mark_room_read")) {
    return writeFrame(error("ProfileLocked")) ? 0 : 68;
  }
  if (payload == request("composer_preview",
                         "{\"attachments\":[\"synthetic-image-metadata\","
                         "\"synthetic-document-metadata\"],"
                         "\"template\":\"accessibility-check\"}")) {
    return writeFrame(success("{\"composer\":{\"attachments\":[],"
                              "\"room\":\"synthetic-general\","
                              "\"template\":\"accessibility-check\"}}"))
               ? 0
               : 68;
  }
  if (payload == request("start_attachment",
                         "{\"attachment\":\"synthetic-image-metadata\","
                         "\"completion\":\"succeed\"}")) {
    return writeFrame(success(
               "{\"attachment\":{\"declared_size_bytes\":32768,"
               "\"display_name\":\"synthetic-image-metadata.bin\","
               "\"kind\":\"synthetic-image-metadata\","
               "\"media_type\":\"image\",\"state\":{\"status\":\"queued\"}}}"))
               ? 0
               : 68;
  }
  if (payload == request("get_attachment")) {
    return writeFrame(
               success("{\"attachment\":{\"declared_size_bytes\":65536,"
                       "\"display_name\":\"synthetic-document-metadata.bin\","
                       "\"kind\":\"synthetic-document-metadata\","
                       "\"media_type\":\"document\","
                       "\"state\":{\"status\":\"ready\"}}}"))
               ? 0
               : 68;
  }
  if (payload == request("create_profile")) {
    const std::array<unsigned char, 4> zero{};
    return writeAll(STDOUT_FILENO, zero.data(), zero.size()) ? 0 : 68;
  }
  if (payload == request("approve_second_device")) {
    constexpr std::array<unsigned char, 4> fragmentHeader{0, 0, 0, 8};
    constexpr std::string_view fragment = "{\"";
    return writeAll(STDOUT_FILENO, fragmentHeader.data(),
                    fragmentHeader.size()) &&
                   writeAll(STDOUT_FILENO, fragment.data(), fragment.size())
               ? 0
               : 68;
  }
  if (payload == request("unlock_profile")) {
    waitUntilKilled();
  }
  if (payload == request("lock_profile")) {
    return writeFrame(
               success("{\"profile\":{\"approval\":\"approved\","
                       "\"lock_state\":\"locked\",\"recovery_warning\":"
                       "\"Synthetic fixture only: no recovery secret exists or "
                       "is accepted.\"},\"status\":{"
                       "\"experimental_linux_spike\":true,\"local_only\":true,"
                       "\"network_io_available\":false,"
                       "\"platform_supported\":false,"
                       "\"stable_projection\":false}}"),
               true)
               ? 0
               : 68;
  }
  if (payload ==
      request("verify_contribution_disabled", "{\"resource\":\"storage\"}")) {
    constexpr std::array<unsigned char, 4> oversized{0, 1, 0, 1};
    return writeAll(STDOUT_FILENO, oversized.data(), oversized.size()) ? 0 : 68;
  }
  if (payload ==
      request("verify_contribution_disabled", "{\"resource\":\"bandwidth\"}")) {
    leaveUncontainedDescendant();
  }
  if (payload ==
      request("verify_contribution_disabled", "{\"resource\":\"compute\"}")) {
    return 0;
  }
  return 69;
}
