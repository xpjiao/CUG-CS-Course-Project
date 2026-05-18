#pragma once

#include <QDate>
#include <QList>
#include <QString>

namespace app::data::repositories {

struct TransactionRecord {
    QString timestamp;
    QString type;
    QString peer;
    QString amount;
    QString balanceAfter;
};

class TransactionRepository {
public:
    explicit TransactionRepository(const QString& dbPath);

    QList<TransactionRecord> findRecent(const QString& accountId, int limit = 500) const;
    QList<TransactionRecord> findByDateRange(const QString& accountId,
                                             const QDate& from,
                                             const QDate& to,
                                             int limit = 500) const;

private:
    QList<TransactionRecord> runQuery(const QString& accountId,
                                      const QString& sql,
                                      const QList<QString>& bindValues) const;

    QString m_dbPath;
};

} // namespace app::data::repositories