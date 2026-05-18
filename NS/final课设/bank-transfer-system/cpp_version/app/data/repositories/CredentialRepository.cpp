#include "app/data/repositories/CredentialRepository.h"

#include "db_init.h"
#include "db_ops.h"

namespace app::data::repositories {

CredentialRepository::CredentialRepository(const QString& dbPath)
    : m_dbPath(dbPath) {}

bool CredentialRepository::findClientKeyHex(const QString& clientId, QString* outKeyHex) const {
    if (!outKeyHex) return false;

    sqlite3* db = db_open(m_dbPath.toLocal8Bit().constData());
    if (!db) return false;

    char kcHex[17] = {};
    const QByteArray clientIdBytes = clientId.toLocal8Bit();
    const int rc = db_get_kc(db, clientIdBytes.constData(), kcHex);
    db_close(db);
    if (rc != 0) return false;

    *outKeyHex = QString::fromLatin1(kcHex);
    return true;
}

} // namespace app::data::repositories