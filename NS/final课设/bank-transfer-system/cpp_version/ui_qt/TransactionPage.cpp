#include "TransactionPage.h"

#include "app/data/repositories/TransactionRepository.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QLabel>
#include <QPushButton>
#include <QTableView>
#include <QHeaderView>
#include <QDateEdit>
#include <QStandardItemModel>
#include <QSortFilterProxyModel>
#include <QStyledItemDelegate>
#include <QPainter>
#include <QDate>
#include <QApplication>
#include <QStyle>

using app::data::repositories::TransactionRecord;
using app::data::repositories::TransactionRepository;

/* 收入/支出颜色委托 */
class TxnDelegate : public QStyledItemDelegate {
public:
    explicit TxnDelegate(int amtCol, QObject* p = nullptr)
        : QStyledItemDelegate(p), m_amtCol(amtCol) {}

    void paint(QPainter* painter, const QStyleOptionViewItem& option,
               const QModelIndex& index) const override {
        if (index.column() == m_amtCol) {
            // 先画背景/选中态，不画文字（避免与彩色文字叠加）
            QStyleOptionViewItem opt(option);
            initStyleOption(&opt, index);
            opt.text.clear();
            QApplication::style()->drawControl(QStyle::CE_ItemViewItem, &opt, painter);
            // 再画彩色文字
            double v = index.data().toString()
                           .remove('+').remove(QChar(0x00A5)).toDouble();
            painter->save();
            painter->setPen(v >= 0 ? QColor("#27AE60") : QColor("#C8102E"));
            QFont f = opt.font;
            f.setBold(true);
            painter->setFont(f);
            painter->drawText(option.rect.adjusted(4, 0, -4, 0),
                              Qt::AlignVCenter | Qt::AlignRight,
                              index.data().toString());
            painter->restore();
        } else {
            QStyledItemDelegate::paint(painter, option, index);
        }
    }
private:
    int m_amtCol;
};

TransactionPage::TransactionPage(const app::session::SessionContext& session,
                                 QWidget* parent)
    : QWidget(parent), m_dbPath(session.dbPath), m_accountId(session.accountId)
    , m_model(nullptr), m_proxy(nullptr)
{
    setupUi();
    refresh();
}

void TransactionPage::setupUi() {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(12);

    auto* title = new QLabel("交易流水", this);
    title->setObjectName("sectionTitle");
    layout->addWidget(title);

    // 筛选栏
    auto* filterBar = new QFrame(this);
    filterBar->setObjectName("card");
    auto* fl = new QHBoxLayout(filterBar);
    fl->setContentsMargins(16, 12, 16, 12);

    fl->addWidget(new QLabel("起始日期：", filterBar));
    m_dateFrom = new QDateEdit(QDate::currentDate().addDays(-30), filterBar);
    m_dateFrom->setCalendarPopup(true);
    m_dateFrom->setDisplayFormat("yyyy-MM-dd");
    fl->addWidget(m_dateFrom);

    fl->addWidget(new QLabel("截止日期：", filterBar));
    m_dateTo = new QDateEdit(QDate::currentDate(), filterBar);
    m_dateTo->setCalendarPopup(true);
    m_dateTo->setDisplayFormat("yyyy-MM-dd");
    fl->addWidget(m_dateTo);

    auto* btnFilter = new QPushButton("查询", filterBar);
    btnFilter->setFixedSize(72, 32);
    connect(btnFilter, &QPushButton::clicked, this, &TransactionPage::applyFilter);
    fl->addWidget(btnFilter);

    auto* btnAll = new QPushButton("全部", filterBar);
    btnAll->setObjectName("secondaryBtn");
    btnAll->setFixedSize(80, 36);
    connect(btnAll, &QPushButton::clicked, [this]{
        m_dateFrom->setDate(QDate(2020, 1, 1));
        m_dateTo->setDate(QDate::currentDate());
        applyFilter();
    });
    fl->addWidget(btnAll);

    fl->addStretch();
    layout->addWidget(filterBar);

    // 表格
    m_table = new QTableView(this);
    m_table->setAlternatingRowColors(true);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->verticalHeader()->setVisible(false);
    m_table->setShowGrid(false);
    m_table->setItemDelegateForColumn(3, new TxnDelegate(3, this));

    layout->addWidget(m_table);
}

void TransactionPage::refresh() {
    TransactionRepository repository(m_dbPath);
    setTransactions(repository.findRecent(m_accountId));
}

void TransactionPage::applyFilter() {
    TransactionRepository repository(m_dbPath);
    setTransactions(repository.findByDateRange(m_accountId,
                                               m_dateFrom->date(),
                                               m_dateTo->date()));
}

void TransactionPage::setTransactions(const QList<TransactionRecord>& records) {
    auto* model = new QStandardItemModel(0, 5, this);
    model->setHorizontalHeaderLabels({"日期时间", "类型", "对方账号", "金额(元)", "余额(元)"});

    for (const TransactionRecord& record : records) {
        QList<QStandardItem*> row;

        auto* tsItem = new QStandardItem(record.timestamp);
        tsItem->setTextAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        row.append(tsItem);

        auto* typeItem = new QStandardItem(record.type);
        typeItem->setTextAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        row.append(typeItem);

        auto* peerItem = new QStandardItem(record.peer);
        peerItem->setTextAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        row.append(peerItem);

        auto* amountItem = new QStandardItem(record.amount);
        amountItem->setTextAlignment(Qt::AlignVCenter | Qt::AlignRight);
        row.append(amountItem);

        auto* balanceItem = new QStandardItem(record.balanceAfter);
        balanceItem->setTextAlignment(Qt::AlignVCenter | Qt::AlignRight);
        row.append(balanceItem);

        model->appendRow(row);
    }

    if (m_model) m_model->deleteLater();
    m_model = model;

    if (m_proxy) m_proxy->deleteLater();
    m_proxy = new QSortFilterProxyModel(this);
    m_proxy->setSourceModel(model);
    m_table->setModel(m_proxy);

    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Fixed);
    m_table->setColumnWidth(0, 150);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Fixed);
    m_table->setColumnWidth(1, 60);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Fixed);
    m_table->setColumnWidth(3, 110);
    m_table->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Fixed);
    m_table->setColumnWidth(4, 110);
}
