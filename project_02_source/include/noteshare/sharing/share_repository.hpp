#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "noteshare/common/error.hpp"
#include "noteshare/sharing/share_types.hpp"
#include "noteshare/storage/database.hpp"

namespace noteshare::sharing {

struct ShareListRow {
    ShareLinkMetadata link;
    std::string original_filename;
    std::string owner_username;
    std::string recipient_username;
};

class ShareRepository {
public:
    explicit ShareRepository(std::shared_ptr<storage::Database> db);

    common::Result<ShareLinkMetadata> create_share(const ShareLinkMetadata& link);

    common::Result<std::optional<ShareLinkMetadata>> find_by_id(const std::string& share_id);

    common::Result<std::vector<ShareListRow>> list_by_owner(std::int64_t owner_user_id);

    common::Result<std::vector<ShareListRow>> list_by_recipient(std::int64_t recipient_user_id);

    common::Result<std::int64_t> revoke_share(
        const std::string& share_id,
        std::int64_t revoked_at);

    /**
     * Atomically increments access_count for an active share link if it is not
     * revoked, not expired (expires_at > now_utc), and below max_uses (if set).
     * Returns true if the slot was consumed, false if the link is no longer usable.
     */
    common::Result<bool> consume_share_access(
        const std::string& share_id,
        std::int64_t now_utc);

    /**
     * Deletes expired, revoked, or exhausted share links owned by owner_user_id.
     * Returns the number of rows removed.
     */
    common::Result<std::int64_t> purge_inactive_by_owner(
        std::int64_t owner_user_id,
        std::int64_t now_utc);

    common::Result<void> record_access_log(
        const std::string& share_id,
        std::int64_t accessor_user_id,
        const std::string& accessor_username,
        const std::string& outcome,
        std::int64_t accessed_at);

    common::Result<std::vector<ShareAccessLogEntry>> list_access_logs(
        const std::string& share_id);

private:
    std::shared_ptr<storage::Database> db_;
};

}  // namespace noteshare::sharing
