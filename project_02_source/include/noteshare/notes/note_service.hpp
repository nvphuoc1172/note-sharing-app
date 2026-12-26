#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "noteshare/auth/auth_service.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/notes/note_repository.hpp"
#include "noteshare/notes/note_types.hpp"

namespace noteshare::notes {

class NoteService {
public:
    static constexpr std::size_t kNoteIdHexLength = 32;
    static constexpr std::size_t kMaxFilenameLength = 255;

    NoteService(
        std::shared_ptr<NoteRepository> repository,
        std::shared_ptr<common::IClock> clock = common::default_system_clock());

    static common::Result<void> validate_note_id(std::string_view note_id);
    static common::Result<void> validate_filename(std::string_view filename);

    common::Result<NoteSummary> upload_note(
        const auth::AuthenticatedPrincipal& actor,
        const UploadNoteInput& input);

    common::Result<std::vector<NoteSummary>> list_notes(
        const auth::AuthenticatedPrincipal& actor);

    common::Result<NoteKeyMetadata> get_note_key_metadata(
        const auth::AuthenticatedPrincipal& actor,
        const std::string& note_id);

    common::Result<NoteDownloadData> download_note(
        const auth::AuthenticatedPrincipal& actor,
        const std::string& note_id);

    common::Result<void> delete_note(
        const auth::AuthenticatedPrincipal& actor,
        const std::string& note_id);

    common::Result<std::size_t> purge_expired_notes();

private:
    std::shared_ptr<NoteRepository> repository_;
    std::shared_ptr<common::IClock> clock_;
};

}  // namespace noteshare::notes
