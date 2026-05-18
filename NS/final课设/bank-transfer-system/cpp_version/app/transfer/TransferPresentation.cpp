#include "app/transfer/TransferPresentation.h"

namespace app::transfer {

int transferStepIndexForState(TransferState state) {
    switch (state) {
    case TransferState::AuthenticatingAS:
        return 0;
    case TransferState::AuthenticatingTGS:
        return 1;
    case TransferState::SubmittingToV:
        return 2;
    default:
        return -1;
    }
}

int transferFailureStepIndex(const TransferResult& result) {
    int failStep = result.stage - 1;
    if (failStep < 0) failStep = 0;
    if (failStep > 2) failStep = 2;
    return failStep;
}

QString transferCompletionLogLine(const TransferResult& result) {
    return result.success
        ? QStringLiteral("✔ Transfer SUCCESS (result=0x00)\n")
        : QStringLiteral("✖ Transfer FAILED\n");
}

TransferDialogModel buildTransferDialogModel(const TransferResult& result,
                                             const TransferRequest& request,
                                             double currentBalance) {
    TransferDialogModel model;

    if (result.success) {
        model.title = QStringLiteral("转账成功");
        model.body = QStringLiteral("✔ 转账已完成\n\n"
                                    "金额：¥ %1\n"
                                    "收款方：%2\n\n"
                                    "剩余可用余额：¥ %3")
                         .arg(request.amount, request.toAccount)
                         .arg(currentBalance, 0, 'f', 2);
        return model;
    }

    QString userReason;
    if (result.stage == 3 && result.txnResult != 0) {
        userReason = QStringLiteral("余额不足\n账户 %1 当前可用余额为 ¥%2，请修改转账金额后重试。")
                         .arg(request.accountId)
                         .arg(currentBalance, 0, 'f', 2);
    } else if (result.stage == 1) {
        userReason = QStringLiteral("身份认证失败（AS 阶段）\n可能原因：密钥配置错误或网络连接超时，请检查服务器状态。");
    } else if (result.stage == 2) {
        userReason = QStringLiteral("票据授权失败（TGS 阶段）\n可能原因：身份票据已过期或会话异常，请重新登录后重试。");
    } else if (result.stage == 3) {
        userReason = QStringLiteral("V 服务连接失败\n可能原因：收款方账号不存在或网络连接异常。");
    } else if (!result.summary.isEmpty()) {
        userReason = result.summary;
    } else {
        userReason = QStringLiteral("初始化失败\n请检查配置文件和服务器是否正常运行。");
    }

    model.title = QStringLiteral("转账失败");
    model.body = QStringLiteral("%1\n\n—— 技术详情 ——\n%2")
                     .arg(userReason,
                          result.detail.isEmpty() ? QStringLiteral("无详细错误信息")
                                                  : result.detail);
    return model;
}

} // namespace app::transfer