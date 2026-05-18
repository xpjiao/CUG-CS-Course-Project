#pragma once

#include <QObject>
#include <QFutureWatcher>

#include <memory>

#include "app/security/ISecurityTransferService.h"
#include "app/transfer/TransferTypes.h"

namespace app::transfer {

class TransferOrchestrator : public QObject {
    Q_OBJECT
public:
    explicit TransferOrchestrator(QObject* parent = nullptr);

    bool isRunning() const;
    void startTransfer(const TransferRequest& request);
    const TransferRequest& lastRequest() const;
    const TransferResult& lastResult() const;

signals:
    void stateChanged(int state);
    void logChunk(const QString& text);
    void transferFinished();

private slots:
    void handleWatcherFinished();
    void appendTraceChunk(const QString& text);
    void activateState(int state);

private:
    void finishWithFailure(const TransferResult& failure);

    QFutureWatcher<int>* m_watcher = nullptr;
    std::unique_ptr<app::security::ISecurityTransferService> m_securityService;
    TransferRequest m_request;
    TransferResult m_lastResult;
    TransferState m_state = TransferState::Idle;
    bool m_running = false;
};

} // namespace app::transfer