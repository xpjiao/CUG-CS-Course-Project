#include "app/data/repositories/UserRepository.h"

#include "db_init.h"
#include "db_ops.h"

namespace app::data::repositories {

UserRepository::UserRepository(const QString& dbPath)
    : m_dbPath(dbPath) {}

int UserRepository::authenticate(const QString& username,
                                 const QString& password,
                                 UserAuthRecord* outRecord) const {
    sqlite3* db = db_open(m_dbPath.toLocal8Bit().constData());
    if (!db) return -3;

    char clientId[16] = {};
    char defaultTo[32] = {};
    const QByteArray usernameBytes = username.toLocal8Bit();
    const QByteArray passwordBytes = password.toLocal8Bit();
    const int rc = db_user_auth(db,
                                usernameBytes.constData(),
                                passwordBytes.constData(),
                                clientId,
                                defaultTo);
    db_close(db);

    if (rc == 0 && outRecord) {
        outRecord->clientId = QString::fromLocal8Bit(clientId);
        outRecord->defaultTo = QString::fromLocal8Bit(defaultTo);
    }
    return rc;
}

} // namespace app::data::repositories