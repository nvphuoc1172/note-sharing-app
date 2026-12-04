#pragma once

#include <exception>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace noteshare::testing {

struct TestFailure : public std::runtime_error {
    explicit TestFailure(const std::string& msg) : std::runtime_error(msg) {}
};

struct TestCaseEntry {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCaseEntry>& registry() {
    static std::vector<TestCaseEntry> tests;
    return tests;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) {
        registry().push_back(TestCaseEntry{name, std::move(fn)});
    }
};

inline int run_all_tests(const char* suite_name) {
    std::cout << "============================================================\n"
              << "Running suite: " << suite_name << " (" << registry().size()
              << " test cases)\n"
              << "============================================================\n";

    int passed = 0;
    int failed = 0;

    for (const auto& tc : registry()) {
        try {
            tc.fn();
            std::cout << "[ PASS ] " << tc.name << "\n";
            ++passed;
        } catch (const std::exception& ex) {
            std::cerr << "[ FAIL ] " << tc.name << "\n         " << ex.what() << "\n";
            ++failed;
        } catch (...) {
            std::cerr << "[ FAIL ] " << tc.name << "\n         Unknown exception\n";
            ++failed;
        }
    }

    std::cout << "------------------------------------------------------------\n"
              << "Summary (" << suite_name << "): " << passed << " passed, "
              << failed << " failed\n"
              << "============================================================\n";
    return failed == 0 ? 0 : 1;
}

template <typename L, typename R>
inline void check_eq(
    const L& lhs,
    const R& rhs,
    const char* file,
    int line,
    const char* lhs_expr,
    const char* rhs_expr) {
    if (!(lhs == rhs)) {
        std::ostringstream oss;
        oss << file << ":" << line << ": REQUIRE_EQ(" << lhs_expr << ", "
            << rhs_expr << ") failed";
        throw TestFailure(oss.str());
    }
}

template <typename L, typename R>
inline void check_ne(
    const L& lhs,
    const R& rhs,
    const char* file,
    int line,
    const char* lhs_expr,
    const char* rhs_expr) {
    if (lhs == rhs) {
        std::ostringstream oss;
        oss << file << ":" << line << ": REQUIRE_NE(" << lhs_expr << ", "
            << rhs_expr << ") failed";
        throw TestFailure(oss.str());
    }
}

}  // namespace noteshare::testing

#define TEST_CASE(name)                                                        \
    static void test_fn_##name();                                              \
    static ::noteshare::testing::Registrar test_reg_##name(                    \
        #name, &test_fn_##name);                                               \
    static void test_fn_##name()

#define REQUIRE_TRUE(expr)                                                     \
    do {                                                                       \
        if (!(expr)) {                                                         \
            std::ostringstream oss_;                                           \
            oss_ << __FILE__ << ":" << __LINE__                                \
                 << ": REQUIRE_TRUE(" #expr ") failed";                        \
            throw ::noteshare::testing::TestFailure(oss_.str());               \
        }                                                                      \
    } while (false)

#define REQUIRE_FALSE(expr)                                                    \
    do {                                                                       \
        if (expr) {                                                            \
            std::ostringstream oss_;                                           \
            oss_ << __FILE__ << ":" << __LINE__                                \
                 << ": REQUIRE_FALSE(" #expr ") failed";                       \
            throw ::noteshare::testing::TestFailure(oss_.str());               \
        }                                                                      \
    } while (false)

#define REQUIRE_EQ(lhs, rhs)                                                   \
    ::noteshare::testing::check_eq(                                            \
        (lhs), (rhs), __FILE__, __LINE__, #lhs, #rhs)

#define REQUIRE_NE(lhs, rhs)                                                   \
    ::noteshare::testing::check_ne(                                            \
        (lhs), (rhs), __FILE__, __LINE__, #lhs, #rhs)
