#pragma once

#include <functional>
#include <QString>

#include "app/session/SessionContext.h"

class QWidget;
class QLabel;
class AccountPage;
class TransactionPage;
class TransferPage;

namespace app::session {

class SessionUiCoordinator {
public:
    explicit SessionUiCoordinator(const SessionContext& session);

    const SessionContext& session() const;
    AccountPage* createAccountPage(QWidget* parent) const;
    TransactionPage* createTransactionPage(QWidget* parent) const;
    TransferPage* createTransferPage(QWidget* parent) const;
    void bindTransferRefresh(TransferPage* transferPage,
                             const std::function<void()>& refreshSummary,
                             TransactionPage* transactionPage) const;
    void refreshSummaryViews(QLabel* balanceLabel, AccountPage* accountPage) const;

private:
    QString formatBalance(double balance) const;
    bool tryLoadBalance(double* outBalance) const;

    SessionContext m_session;
};

} // namespace app::session