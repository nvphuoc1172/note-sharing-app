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
    std::string recipient_username;
};

class ShareRepository {
public:
    explicit ShareRepository(std::shared_ptr<storage::Database> db);

    common::Result<ShareLinkMetadata> create_share(const ShareLinkMetadata& link);

    common::Result<std::optional<ShareLinkMetadata>> find_by_id(const std::string& share_id);

    common::Result<std::vector<ShareListRow>> list_by_owner(std::int64_t owner_user_id);

    common::Result<std::int64_t> revoke_share(
        const std::string& share_id,
        std::int64_t revoked_at);

private:
    std::shared_ptr<storage::Database> db_;
};

}  // namespace noteshare::sharing
