#pragma once

namespace twilight {

class function_t;

namespace analysis {

void ensure_liveness(const function_t& fn);

}

}
