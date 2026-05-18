#include "app/security/KerberosTransferService.h"

#include "app/data/repositories/AccountRepository.h"
#include "app/data/repositories/CredentialRepository.h"
#include "client_core.h"

#include <cstring>

namespace app::security {

using app::data::repositories::AccountRepository;
using app::data::repositories::CredentialRepository;
using app::transfer::TransferRequest;
using app::transfer::TransferResult;
using app::transfer::TransferState;

static KerberosTransferService* g_active_service = nullptr;

static void s_security_trace_callback(const char* msg) {
    if (!g_active_service || !msg) return;

    TransferState state = TransferState::Idle;
    if (std::strstr(msg, "Step 1/3")) {
        state = TransferState::AuthenticatingAS;
    } else if (std::strstr(msg, "Step 2/3")) {
        state = TransferState::AuthenticatingTGS;
    } else if (std::strstr(msg, "Step 3/3")) {
        state = TransferState::SubmittingToV;
    }

    g_active_service->emitTrace(QString::fromUtf8(msg), state);
}

bool KerberosTransferService::prepareTransfer(const TransferRequest& request,
                                             TransferResult& failure) {
    if (request.toAccount.trimmed().isEmpty()) {
        failure.success = false;
        failure.summary = QStringLiteral("收款账户不能为空");
        failure.detail = QStringLiteral("请输入有效的收款账户后再发起转账。");
        return false;
    }

    if (request.toAccount == request.accountId) {
        failure.success = false;
        failure.summary = QStringLiteral("不能向自己转账");
        failure.detail = QStringLiteral("付款账户与收款账户不能相同，请更换收款方账号。");
        return false;
    }

    bool amountOk = false;
    const double amountValue = request.amount.toDouble(&amountOk);
    if (!amountOk || amountValue <= 0.0) {
        failure.success = false;
        failure.summary = QStringLiteral("转账金额无效");
        failure.detail = QStringLiteral("请输入大于 0 的合法转账金额后重试。");
        return false;
    }

    AccountRepository accountRepository(request.dbPath, QStringLiteral("transferPrecheck"));
    double currentBalance = 0.0;
    if (!accountRepository.findBalance(request.accountId, &currentBalance)) {
        failure.success = false;
        failure.summary = QStringLiteral("付款账户无效");
        failure.detail = QStringLiteral("未找到付款账户 %1，或无法读取当前余额。")
                             .arg(request.accountId);
        return false;
    }

    if (amountValue > currentBalance) {
        failure.success = false;
        failure.summary = QStringLiteral("余额不足");
        failure.detail = QStringLiteral("账户 %1 当前可用余额为 ¥%2，无法完成 ¥%3 的转账。")
                             .arg(request.accountId)
                             .arg(currentBalance, 0, 'f', 2)
                             .arg(amountValue, 0, 'f', 2);
        return false;
    }

    if (!accountRepository.exists(request.toAccount)) {
        failure.success = false;
        failure.summary = QStringLiteral("收款账户不存在");
        failure.detail = QStringLiteral("未找到收款账户 %1，请检查账号后重试。")
                             .arg(request.toAccount);
        return false;
    }

    CredentialRepository repository(request.dbPath);
    QString kcHex;
    if (!repository.findClientKeyHex(request.clientId, &kcHex)) {
        failure.success = false;
        failure.summary = QStringLiteral("客户端密钥未找到");
        failure.detail = QStringLiteral("未找到当前客户端对应的 Kc 密钥");
        return false;
    }

    return true;
}

void KerberosTransferService::setTraceHandler(SecurityTraceHandler handler) {
    m_traceHandler = std::move(handler);
    g_active_service = m_traceHandler ? this : nullptr;
    client_core_set_trace(m_traceHandler ? s_security_trace_callback : nullptr);
}

void KerberosTransferService::emitTrace(const QString& text, TransferState state) {
    if (m_traceHandler) {
        m_traceHandler(text, state);
    }
}

int KerberosTransferService::executeTransfer(const TransferRequest& request) {
    const QByteArray cfg = QByteArrayLiteral("keys\\nodes.conf");
    const QByteArray clientId = request.clientId.toLocal8Bit();
    const QByteArray serviceId = request.serviceId.toLocal8Bit();
    const QByteArray fromAccount = request.accountId.toLocal8Bit();
    const QByteArray toAccount = request.toAccount.toLocal8Bit();
    const QByteArray amount = request.amount.toLocal8Bit();
    const QByteArray purpose = request.purpose.toLocal8Bit();

    return client_run_transfer(cfg.constData(),
                               clientId.constData(),
                               serviceId.constData(),
                               fromAccount.constData(),
                               toAccount.constData(),
                               amount.constData(),
                               purpose.constData());
}

TransferResult KerberosTransferService::collectLastResult(int resultCode) const {
    ClientLastResult rawResult{};
    client_core_get_last_result(&rawResult);

    TransferResult result;
    result.success = (resultCode == 0);
    result.resultCode = resultCode;
    result.stage = rawResult.stage;
    result.serverErrorCode = rawResult.server_error_code;
    result.txnResult = rawResult.txn_result;
    result.summary = QString::fromUtf8(rawResult.summary);
    result.detail = QString::fromUtf8(rawResult.detail);
    return result;
}

} // namespace app::security