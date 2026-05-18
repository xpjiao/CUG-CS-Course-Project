#include "app/session/SessionUiCoordinator.h"

#include "app/data/repositories/AccountRepository.h"
#include "ui_qt/AccountPage.h"
#include "ui_qt/TransactionPage.h"
#include "ui_qt/TransferPage.h"

#include <QLabel>
#include <QObject>

namespace app::session {

using app::data::repositories::AccountRepository;

SessionUiCoordinator::SessionUiCoordinator(const SessionContext& session)
    : m_session(session) {}

const SessionContext& SessionUiCoordinator::session() const {
    return m_session;
}

AccountPage* SessionUiCoordinator::createAccountPage(QWidget* parent) const {
    return new AccountPage(m_session, parent);
}

TransactionPage* SessionUiCoordinator::createTransactionPage(QWidget* parent) const {
    return new TransactionPage(m_session, parent);
}

TransferPage* SessionUiCoordinator::createTransferPage(QWidget* parent) const {
    return new TransferPage(m_session, parent);
}

void SessionUiCoordinator::bindTransferRefresh(TransferPage* transferPage,
                                               const std::function<void()>& refreshSummary,
                                               TransactionPage* transactionPage) const {
    if (!transferPage) return;

    QObject::connect(transferPage, &TransferPage::transferDone, transferPage, [=] {
        if (refreshSummary) {
            refreshSummary();
        }
        if (transactionPage) {
            transactionPage->refresh();
        }
        transferPage->refreshBalance();
    });
}

void SessionUiCoordinator::refreshSummaryViews(QLabel* balanceLabel,
                                               AccountPage* accountPage) const {
    double balance = 0.0;
    if (balanceLabel && tryLoadBalance(&balance)) {
        balanceLabel->setText(formatBalance(balance));
    }

    if (accountPage) {
        accountPage->refresh();
    }
}

QString SessionUiCoordinator::formatBalance(double balance) const {
    return QString("\xc2\xa5 %1").arg(balance, 0, 'f', 2);
}

bool SessionUiCoordinator::tryLoadBalance(double* outBalance) const {
    AccountRepository repository(m_session.dbPath, QStringLiteral("mainWin"));
    return repository.findBalance(m_session.accountId, outBalance);
}

} // namespace app::session