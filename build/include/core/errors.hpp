#pragma once

#include <stdexcept>

namespace twilight {

class error_t : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class io_error_t : public error_t {
public:
    using error_t::error_t;
};

class layout_error_t : public error_t {
public:
    using error_t::error_t;
};

class stale_handle_error_t : public error_t {
public:
    using error_t::error_t;
};

class decode_error_t : public error_t {
public:
    using error_t::error_t;
};

class guard_error_t : public error_t {
public:
    using error_t::error_t;
};

class unwind_error_t : public error_t {
public:
    using error_t::error_t;
};

}
