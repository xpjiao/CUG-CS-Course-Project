#pragma once
#include <QWidget>
#include <QString>

#include "app/data/repositories/TransactionRepository.h"
#include "app/session/SessionContext.h"

QT_BEGIN_NAMESPACE
class QTableView;
class QDateEdit;
class QStandardItemModel;
class QSortFilterProxyModel;
QT_END_NAMESPACE

class TransactionPage : public QWidget {
    Q_OBJECT
public:
    TransactionPage(const app::session::SessionContext& session,
                    QWidget* parent = nullptr);

public slots:
    void refresh();
    void applyFilter();

private:
    void setupUi();
    void setTransactions(const QList<app::data::repositories::TransactionRecord>& records);

    QString                  m_dbPath;
    QString                  m_accountId;
    QTableView*              m_table;
    QDateEdit*               m_dateFrom;
    QDateEdit*               m_dateTo;
    QStandardItemModel*       m_model;
    QSortFilterProxyModel*   m_proxy;
};
