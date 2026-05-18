#pragma once

#include <QString>

namespace app::transfer {

enum class TransferState {
    Idle = 0,
    PreparingTransfer,
    AuthenticatingAS,
    AuthenticatingTGS,
    SubmittingToV,
    Success,
    Failed
};

struct TransferRequest {
    QString dbPath;
    QString accountId;
    QString clientId;
    QString toAccount;
    QString amount;
    QString serviceId = QStringLiteral("V");
    QString purpose = QStringLiteral("Qt-UI");
};

struct TransferResult {
    bool success = false;
    int resultCode = -1;
    int stage = 0;
    unsigned int serverErrorCode = 0;
    unsigned int txnResult = 0;
    QString summary;
    QString detail;
};

} // namespace app::transfer