#pragma once

#include <QString>

#include "app/transfer/TransferTypes.h"

namespace app::transfer {

struct TransferDialogModel {
    QString title;
    QString body;
};

int transferStepIndexForState(TransferState state);
int transferFailureStepIndex(const TransferResult& result);
QString transferCompletionLogLine(const TransferResult& result);
TransferDialogModel buildTransferDialogModel(const TransferResult& result,
                                             const TransferRequest& request,
                                             double currentBalance);

} // namespace app::transfer