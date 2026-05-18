#pragma once

#include <functional>

#include "app/transfer/TransferTypes.h"

namespace app::security {

using SecurityTraceHandler = std::function<void(const QString&, app::transfer::TransferState)>;

class ISecurityTransferService {
public:
    virtual ~ISecurityTransferService() = default;

    virtual bool prepareTransfer(const app::transfer::TransferRequest& request,
                                 app::transfer::TransferResult& failure) = 0;
    virtual void setTraceHandler(SecurityTraceHandler handler) = 0;
    virtual int executeTransfer(const app::transfer::TransferRequest& request) = 0;
    virtual app::transfer::TransferResult collectLastResult(int resultCode) const = 0;
};

} // namespace app::security