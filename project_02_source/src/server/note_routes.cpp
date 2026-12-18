#include "noteshare/server/note_routes.hpp"

#include <string>

#include <nlohmann/json.hpp>

#include "noteshare/common/encoding.hpp"
#include "noteshare/common/protocol.hpp"
#include "noteshare/server/auth_routes.hpp"

namespace noteshare::server {

namespace {

std::string get_auth_header(const httplib::Request& req) {
    if (req.has_header(common::protocol::kAuthHeaderName)) {
        return req.get_header_value(common::protocol::kAuthHeaderName);
    }
    return "";
}

nlohmann::json summary_to_json(const notes::NoteSummary& s) {
    return {
        {"note_id", s.note_id},
        {"owner_user_id", s.owner_user_id},
        {"original_filename", s.original_filename},
        {"file_size", s.file_size},
        {"created_at", s.created_at},
        {"updated_at", s.updated_at}
    };
}

}  // namespace

void register_note_routes(
    httplib::Server& http,
    std::shared_ptr<notes::NoteService> note_service,
    std::shared_ptr<access_control::AccessControl> access_control) {
    // POST /api/v1/notes
    http.Post(
        common::protocol::kNotesEndpointPrefix,
        [note_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (!body.is_object() ||
                !body.contains("note_id") || !body["note_id"].is_string() ||
                !body.contains("original_filename") || !body["original_filename"].is_string() ||
                !body.contains("file_size") || !body["file_size"].is_number_integer() ||
                !body.contains("owner_wrapped_key") || !body["owner_wrapped_key"].is_string() ||
                !body.contains("encrypted_blob") || !body["encrypted_blob"].is_string()) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Upload requires 'note_id', 'original_filename', 'file_size', "
                    "'owner_wrapped_key', and 'encrypted_blob'");
                return;
            }

            auto wrapped_res =
                common::base64url_decode(body["owner_wrapped_key"].get<std::string>());
            auto blob_res =
                common::base64url_decode(body["encrypted_blob"].get<std::string>());
            if (!wrapped_res || !blob_res) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Malformed base64url in 'owner_wrapped_key' or 'encrypted_blob'");
                return;
            }

            notes::UploadNoteInput input;
            input.note_id = body["note_id"].get<std::string>();
            input.original_filename = body["original_filename"].get<std::string>();
            input.file_size = body["file_size"].get<std::int64_t>();
            input.owner_wrapped_key = std::move(wrapped_res.value());
            input.encrypted_blob = std::move(blob_res.value());

            auto upload_res = note_service->upload_note(principal_res.value(), input);
            if (!upload_res) {
                send_json_error(res, upload_res.error().code, upload_res.error().message);
                return;
            }

            send_json_success(res, 201, summary_to_json(upload_res.value()));
        });

    // GET /api/v1/notes
    http.Get(
        common::protocol::kNotesEndpointPrefix,
        [note_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            auto list_res = note_service->list_notes(principal_res.value());
            if (!list_res) {
                send_json_error(res, list_res.error().code, list_res.error().message);
                return;
            }

            nlohmann::json arr = nlohmann::json::array();
            for (const auto& item : list_res.value()) {
                arr.push_back(summary_to_json(item));
            }
            send_json_success(res, 200, {{"notes", arr}});
        });

    // GET /api/v1/notes/<note_id>
    http.Get(
        R"(/api/v1/notes/([A-Za-z0-9_-]+))",
        [note_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const std::string note_id = req.matches[1].str();
            auto dl_res = note_service->download_note(principal_res.value(), note_id);
            if (!dl_res) {
                send_json_error(res, dl_res.error().code, dl_res.error().message);
                return;
            }

            const auto& d = dl_res.value();
            nlohmann::json payload = summary_to_json(d.summary);
            payload["owner_wrapped_key"] = common::base64url_encode(d.owner_wrapped_key);
            payload["encrypted_blob"] = common::base64url_encode(d.encrypted_blob);
            send_json_success(res, 200, payload);
        });

    // DELETE /api/v1/notes/<note_id>
    http.Delete(
        R"(/api/v1/notes/([A-Za-z0-9_-]+))",
        [note_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const std::string note_id = req.matches[1].str();
            auto del_res = note_service->delete_note(principal_res.value(), note_id);
            if (!del_res) {
                send_json_error(res, del_res.error().code, del_res.error().message);
                return;
            }

            send_json_success(res, 200, {{"note_id", note_id}, {"deleted", true}});
        });
}

}  // namespace noteshare::server
