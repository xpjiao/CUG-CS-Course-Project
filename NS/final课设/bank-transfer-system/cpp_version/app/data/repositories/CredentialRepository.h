#pragma once

#include <QString>

namespace app::data::repositories {

class CredentialRepository {
public:
    explicit CredentialRepository(const QString& dbPath);

    bool findClientKeyHex(const QString& clientId, QString* outKeyHex) const;

private:
    QString m_dbPath;
};

} // namespace app::data::repositories