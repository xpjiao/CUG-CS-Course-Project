#pragma once

#include <QString>

class QSqlDatabase;

namespace app::data::repositories {

class AccountRepository {
public:
    AccountRepository(const QString& dbPath, const QString& connectionName);

    bool findBalance(const QString& accountId, double* outBalance) const;
    bool exists(const QString& accountId) const;

private:
    QSqlDatabase openDatabase() const;

    QString m_dbPath;
    QString m_connectionName;
};

} // namespace app::data::repositories