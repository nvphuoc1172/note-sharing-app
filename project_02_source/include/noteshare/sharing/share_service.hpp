#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "noteshare/auth/auth_service.hpp"
#include "noteshare/auth/user_repository.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/notes/note_repository.hpp"
#include "noteshare/sharing/share_repository.hpp"
#include "noteshare/sharing/share_types.hpp"

namespace noteshare::sharing {

class ShareService {
public:
    ShareService(
        std::shared_ptr<ShareRepository> share_repo,
        std::shared_ptr<notes::NoteRepository> note_repo,
        std::shared_ptr<auth::UserRepository> user_repo,
        std::shared_ptr<common::IClock> clock = common::default_system_clock());

    common::Result<ShareSummary> create_share(
        const auth::AuthenticatedPrincipal& actor,
        const CreateShareInput& input);

    common::Result<std::vector<ShareSummary>> list_shares(
        const auth::AuthenticatedPrincipal& actor);

    common::Result<std::vector<ShareSummary>> list_received_shares(
        const auth::AuthenticatedPrincipal& actor);

    common::Result<ShareAccessPayload> open_share(
        const auth::AuthenticatedPrincipal& actor,
        const std::string& share_id);

    common::Result<std::int64_t> revoke_share(
        const auth::AuthenticatedPrincipal& actor,
        const std::string& share_id);

    common::Result<std::int64_t> purge_expired_shares(
        const auth::AuthenticatedPrincipal& actor);

    common::Result<std::vector<ShareAccessLogEntry>> list_share_logs(
        const auth::AuthenticatedPrincipal& actor,
        const std::string& share_id);

private:
    std::string compute_status(
        const ShareLinkMetadata& link,
        std::int64_t now_utc) const;

    std::shared_ptr<ShareRepository> share_repo_;
    std::shared_ptr<notes::NoteRepository> note_repo_;
    std::shared_ptr<auth::UserRepository> user_repo_;
    std::shared_ptr<common::IClock> clock_;
};

}  // namespace noteshare::sharing
