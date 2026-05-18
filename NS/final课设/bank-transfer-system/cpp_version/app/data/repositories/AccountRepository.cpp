#include "app/data/repositories/AccountRepository.h"

#include <QSqlDatabase>
#include <QSqlQuery>

namespace app::data::repositories {

AccountRepository::AccountRepository(const QString& dbPath,
                                     const QString& connectionName)
    : m_dbPath(dbPath)
    , m_connectionName(connectionName) {}

bool AccountRepository::findBalance(const QString& accountId, double* outBalance) const {
    if (!outBalance) return false;

    QSqlDatabase db = openDatabase();
    if (!db.isValid()) return false;
    if (!db.isOpen() && !db.open()) return false;

    QSqlQuery query(db);
    query.prepare("SELECT balance FROM accounts WHERE account_id=?");
    query.addBindValue(accountId);
    if (!query.exec() || !query.next()) return false;

    *outBalance = query.value(0).toDouble();
    return true;
}

bool AccountRepository::exists(const QString& accountId) const {
    QSqlDatabase db = openDatabase();
    if (!db.isValid()) return false;
    if (!db.isOpen() && !db.open()) return false;

    QSqlQuery query(db);
    query.prepare("SELECT 1 FROM accounts WHERE account_id=? LIMIT 1");
    query.addBindValue(accountId);
    return query.exec() && query.next();
}

QSqlDatabase AccountRepository::openDatabase() const {
    if (QSqlDatabase::contains(m_connectionName)) {
        return QSqlDatabase::database(m_connectionName);
    }

    QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE", m_connectionName);
    db.setDatabaseName(m_dbPath);
    return db;
}

} // namespace app::data::repositories