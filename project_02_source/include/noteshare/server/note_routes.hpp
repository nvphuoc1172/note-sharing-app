#pragma once

#include <memory>

#include <httplib/httplib.h>

#include "noteshare/access_control/access_control.hpp"
#include "noteshare/notes/note_service.hpp"

namespace noteshare::server {

void register_note_routes(
    httplib::Server& http,
    std::shared_ptr<notes::NoteService> note_service,
    std::shared_ptr<access_control::AccessControl> access_control);

}  // namespace noteshare::server
