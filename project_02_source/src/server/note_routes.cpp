#include "noteshare/server/note_routes.hpp"

#include <charconv>
#include <optional>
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

std::optional<std::int64_t> parse_int64(std::string_view s) {
    if (s.empty()) {
        return std::nullopt;
    }
    std::int64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        return std::nullopt;
    }
    return v;
}

nlohmann::json summary_to_json(const notes::NoteSummary& s) {
    nlohmann::json j = {
        {"note_id", s.note_id},
        {"owner_user_id", s.owner_user_id},
        {"original_filename", s.original_filename},
        {"file_size", s.file_size},
        {"created_at", s.created_at},
        {"updated_at", s.updated_at}
    };
    if (s.expires_at.has_value()) {
        j["expires_at"] = *s.expires_at;
    } else {
        j["expires_at"] = nullptr;
    }
    return j;
}

}  // namespace

void register_note_routes(
    httplib::Server& http,
    std::shared_ptr<notes::NoteService> note_service,
    std::shared_ptr<access_control::AccessControl> access_control) {
    // POST /api/v1/notes/binary (Zero-Base64 raw binary ciphertext upload)
    http.Post(
        common::protocol::kNotesBinaryUploadEndpoint,
        [note_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            if (!req.has_header("X-NoteShare-Note-Id") ||
                !req.has_header("X-NoteShare-Filename-B64") ||
                !req.has_header("X-NoteShare-File-Size") ||
                !req.has_header("X-NoteShare-Wrapped-Key")) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Binary upload requires X-NoteShare-Note-Id, X-NoteShare-Filename-B64, "
                    "X-NoteShare-File-Size, and X-NoteShare-Wrapped-Key headers");
                return;
            }

            auto filename_res =
                common::base64url_decode_to_string(req.get_header_value("X-NoteShare-Filename-B64"));
            auto wrapped_res =
                common::base64url_decode(req.get_header_value("X-NoteShare-Wrapped-Key"));
            auto size_opt = parse_int64(req.get_header_value("X-NoteShare-File-Size"));
            if (!filename_res || !wrapped_res || !size_opt.has_value()) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Malformed binary upload metadata headers");
                return;
            }

            std::optional<std::int64_t> expires_at;
            if (req.has_header("X-NoteShare-Expires-At")) {
                const std::string exp_hdr = req.get_header_value("X-NoteShare-Expires-At");
                if (!exp_hdr.empty()) {
                    auto exp_opt = parse_int64(exp_hdr);
                    if (!exp_opt.has_value()) {
                        send_json_error(
                            res,
                            common::ErrorCode::InvalidInput,
                            "Malformed X-NoteShare-Expires-At header");
                        return;
                    }
                    expires_at = *exp_opt;
                }
            }

            notes::UploadNoteInput input;
            input.note_id = req.get_header_value("X-NoteShare-Note-Id");
            input.original_filename = std::move(filename_res.value());
            input.file_size = *size_opt;
            input.expires_at = expires_at;
            input.owner_wrapped_key = std::move(wrapped_res.value());
            input.encrypted_blob.assign(
                reinterpret_cast<const std::uint8_t*>(req.body.data()),
                reinterpret_cast<const std::uint8_t*>(req.body.data()) + req.body.size());

            auto upload_res = note_service->upload_note(principal_res.value(), input);
            if (!upload_res) {
                send_json_error(res, upload_res.error().code, upload_res.error().message);
                return;
            }

            send_json_success(res, 201, summary_to_json(upload_res.value()));
        });

    // POST /api/v1/notes (JSON + Base64URL upload)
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
            if (body.contains("expires_at") && !body["expires_at"].is_null()) {
                if (!body["expires_at"].is_number_integer()) {
                    send_json_error(
                        res, common::ErrorCode::InvalidInput, "'expires_at' must be an integer");
                    return;
                }
                input.expires_at = body["expires_at"].get<std::int64_t>();
            }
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

    // GET /api/v1/notes/<note_id>/key (Metadata + 60B wrapped key only, zero blob download)
    http.Get(
        R"(/api/v1/notes/([A-Za-z0-9_-]+)/key)",
        [note_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const std::string note_id = req.matches[1].str();
            auto key_res = note_service->get_note_key_metadata(principal_res.value(), note_id);
            if (!key_res) {
                send_json_error(res, key_res.error().code, key_res.error().message);
                return;
            }

            nlohmann::json payload = summary_to_json(key_res.value().summary);
            payload["owner_wrapped_key"] =
                common::base64url_encode(key_res.value().owner_wrapped_key);
            send_json_success(res, 200, payload);
        });

    // GET /api/v1/notes/<note_id>/binary (Zero-Base64 raw binary ciphertext download)
    http.Get(
        R"(/api/v1/notes/([A-Za-z0-9_-]+)/binary)",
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
            res.status = 200;
            res.set_header("X-NoteShare-Note-Id", d.summary.note_id);
            res.set_header("X-NoteShare-Owner-Id", std::to_string(d.summary.owner_user_id));
            res.set_header(
                "X-NoteShare-Filename-B64",
                common::base64url_encode_string(d.summary.original_filename));
            res.set_header("X-NoteShare-File-Size", std::to_string(d.summary.file_size));
            if (d.summary.expires_at.has_value()) {
                res.set_header("X-NoteShare-Expires-At", std::to_string(*d.summary.expires_at));
            }
            res.set_header("X-NoteShare-Created-At", std::to_string(d.summary.created_at));
            res.set_header("X-NoteShare-Updated-At", std::to_string(d.summary.updated_at));
            res.set_header(
                "X-NoteShare-Wrapped-Key", common::base64url_encode(d.owner_wrapped_key));
            res.set_content(
                reinterpret_cast<const char*>(d.encrypted_blob.data()),
                d.encrypted_blob.size(),
                common::protocol::kOctetStreamContentType);
        });

    // GET /api/v1/notes/<note_id> (JSON + Base64URL download)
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
