#pragma once

#include <QString>

namespace app::session {

struct SessionContext {
    QString dbPath;
    QString accountId;
    QString clientId;
    QString defaultTo;
};

} // namespace app::session