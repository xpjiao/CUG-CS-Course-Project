#include "app/data/repositories/TransactionRepository.h"

#include <QSqlDatabase>
#include <QSqlQuery>
#include <QVariant>

namespace app::data::repositories {

namespace {

QString nextConnectionName() {
    static int connectionIndex = 0;
    return QString("txnRepo%1").arg(connectionIndex++);
}

}

TransactionRepository::TransactionRepository(const QString& dbPath)
    : m_dbPath(dbPath) {}

QList<TransactionRecord> TransactionRepository::findRecent(const QString& accountId,
                                                           int limit) const {
    const QString sql =
        "SELECT ts, type, peer, "
        "  CASE WHEN amount<0 THEN printf('%.2f',amount)"
        "       ELSE printf('+%.2f',amount) END AS amount,"
        "  printf('%.2f',balance_after) AS balance_after "
        "FROM transactions WHERE account_id=? "
        "ORDER BY id DESC LIMIT %1;";
    return runQuery(accountId, sql.arg(limit), {});
}

QList<TransactionRecord> TransactionRepository::findByDateRange(const QString& accountId,
                                                                const QDate& from,
                                                                const QDate& to,
                                                                int limit) const {
    const QString sql =
        "SELECT ts, type, peer, "
        "  CASE WHEN amount<0 THEN printf('%.2f',amount)"
        "       ELSE printf('+%.2f',amount) END AS amount,"
        "  printf('%.2f',balance_after) AS balance_after "
        "FROM transactions WHERE account_id=? AND ts>=? AND ts<=? "
        "ORDER BY id DESC LIMIT %1;";
    return runQuery(accountId,
                    sql.arg(limit),
                    {from.toString("yyyy-MM-dd") + " 00:00:00",
                     to.toString("yyyy-MM-dd") + " 23:59:59"});
}

QList<TransactionRecord> TransactionRepository::runQuery(const QString& accountId,
                                                         const QString& sql,
                                                         const QList<QString>& bindValues) const {
    QList<TransactionRecord> records;
    const QString connectionName = nextConnectionName();

    {
        QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE", connectionName);
        db.setDatabaseName(m_dbPath);
        if (!db.open()) {
            return records;
        }

        QSqlQuery query(db);
        query.prepare(sql);
        query.addBindValue(accountId);
        for (const QString& value : bindValues) {
            query.addBindValue(value);
        }

        if (query.exec()) {
            while (query.next()) {
                records.append(TransactionRecord{
                    query.value(0).toString(),
                    query.value(1).toString(),
                    query.value(2).toString(),
                    query.value(3).toString(),
                    query.value(4).toString(),
                });
            }
        }

        query.finish();
        db.close();
    }

    QSqlDatabase::removeDatabase(connectionName);
    return records;
}

} // namespace app::data::repositories