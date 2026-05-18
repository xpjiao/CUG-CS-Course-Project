#pragma once

#include "app/security/ISecurityTransferService.h"

namespace app::security {

class KerberosTransferService : public ISecurityTransferService {
public:
    KerberosTransferService() = default;

    bool prepareTransfer(const app::transfer::TransferRequest& request,
                         app::transfer::TransferResult& failure) override;
    void setTraceHandler(SecurityTraceHandler handler) override;
    int executeTransfer(const app::transfer::TransferRequest& request) override;
    app::transfer::TransferResult collectLastResult(int resultCode) const override;

    void emitTrace(const QString& text, app::transfer::TransferState state);

private:
    SecurityTraceHandler m_traceHandler;
};

} // namespace app::security