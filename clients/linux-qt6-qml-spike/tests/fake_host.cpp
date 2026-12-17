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
         std::string_view(argv[1]) == "--stdio-protocol-v2" &&
         ::getcwd(directory.data(), directory.size()) != nullptr &&
         std::string_view(directory.data()) == "/" && environmentIsExact() &&
         ::getsid(0) == ::getpid() && ::getpgrp() == ::getpid() &&
         ::getuid() == ::geteuid() && ::getgid() == ::getegid() &&
         ::getrlimit(RLIMIT_CORE, &coreLimit) == 0 && coreLimit.rlim_cur == 0 &&
         descriptorsAreExact();
}

[[nodiscard]] std::string request(const std::string_view operation,
                                  const std::string_view arguments = "{}") {
  return std::string("{\"arguments\":") + std::string(arguments) +
         ",\"operation\":\"" + std::string(operation) +
         "\",\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
         "\"request_id\":1,\"version\":{\"major\":2,\"minor\":0}}";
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
    constexpr std::string_view response =
        "{\"ok\":true,\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
        "\"request_id\":1,\"result\":{\"status\":{"
        "\"experimental_linux_spike\":true,\"local_only\":true,"
        "\"network_io_available\":false,\"platform_supported\":false,"
        "\"stable_projection\":false}},"
        "\"version\":{\"major\":2,\"minor\":0}}";
    return writeFrame(response) ? 0 : 68;
  }
  if (payload ==
      request("select_room", "{\"room\":\"synthetic-accessibility\"}")) {
    constexpr std::string_view response =
        "{\"error\":{\"code\":\"ProfileLocked\"},\"ok\":false,"
        "\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
        "\"request_id\":1,\"version\":{\"major\":2,\"minor\":0}}";
    return writeFrame(response) ? 0 : 68;
  }
  if (payload == request("select_room", "{\"room\":\"synthetic-general\"}")) {
    constexpr std::string_view response =
        "{\"ok\":true,\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
        "\"request_id\":1,\"result\":{\"selected_room\":{"
        "\"selector\":\"synthetic-general\",\"title\":\"Synthetic general\","
        "\"unread_count\":4}},\"version\":{\"major\":2,\"minor\":0}}";
    return writeFrame(response) ? 0 : 68;
  }
  if (payload == request("timeline_page", "{\"count\":1,\"start\":0}")) {
    constexpr std::string_view response =
        "{\"ok\":true,\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
        "\"request_id\":1,\"result\":{\"page\":{\"has_more\":true,"
        "\"items\":[{\"accessible_label\":\"Synthetic local status row\","
        "\"kind\":\"status\",\"ordinal\":0}],\"next_start\":1,"
        "\"total_items\":10000}},\"version\":{\"major\":2,\"minor\":0}}";
    return writeFrame(response) ? 0 : 68;
  }
  if (payload ==
      request("search_room", "{\"maximum_results\":1,\"term\":\"status\"}")) {
    constexpr std::string_view response =
        "{\"ok\":true,\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
        "\"request_id\":1,\"result\":{\"search\":{\"items\":[{"
        "\"accessible_label\":\"Synthetic local status row\","
        "\"kind\":\"status\",\"ordinal\":0}],\"truncated\":true}},"
        "\"version\":{\"major\":2,\"minor\":0}}";
    return writeFrame(response) ? 0 : 68;
  }
  if (payload == request("mark_room_read")) {
    constexpr std::string_view response =
        "{\"error\":{\"code\":\"ProfileLocked\"},\"ok\":false,"
        "\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
        "\"request_id\":1,\"version\":{\"major\":2,\"minor\":0}}";
    return writeFrame(response) ? 0 : 68;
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
    constexpr std::string_view response =
        "{\"ok\":true,\"protocol\":\"org.wobbegong.client-core-stdio/v2\","
        "\"request_id\":1,\"result\":{\"profile\":{"
        "\"approval\":\"approved\",\"lock_state\":\"locked\","
        "\"recovery_warning\":\"Synthetic fixture only: no recovery secret "
        "exists or is accepted.\"},\"status\":{"
        "\"experimental_linux_spike\":true,\"local_only\":true,"
        "\"network_io_available\":false,\"platform_supported\":false,"
        "\"stable_projection\":false}},"
        "\"version\":{\"major\":2,\"minor\":0}}";
    return writeFrame(response, true) ? 0 : 68;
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
