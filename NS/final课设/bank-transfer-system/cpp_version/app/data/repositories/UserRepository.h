#pragma once

#include <QString>

namespace app::data::repositories {

struct UserAuthRecord {
    QString clientId;
    QString defaultTo;
};

class UserRepository {
public:
    explicit UserRepository(const QString& dbPath);

    int authenticate(const QString& username,
                     const QString& password,
                     UserAuthRecord* outRecord) const;

private:
    QString m_dbPath;
};

} // namespace app::data::repositories