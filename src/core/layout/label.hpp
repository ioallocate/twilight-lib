#pragma once

#include "core/errors.hpp"

namespace twilight {

struct item_t;

class label_t {
public:
    bool handle_is_bound() const noexcept { return marker_ != nullptr; }
    item_t* handle_marker() const noexcept { return marker_; }

    void handle_attach(item_t* marker) {
        if (marker_ != nullptr)
            throw layout_error_t("label is bound twice");
        marker_ = marker;
    }

private:
    item_t* marker_ = nullptr;
};

}
