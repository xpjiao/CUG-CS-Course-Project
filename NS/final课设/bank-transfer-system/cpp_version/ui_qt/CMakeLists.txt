# ui_qt/CMakeLists.txt  —  Qt6 客户端构建
set(QT_SRCS
    main.cpp
    LoginDialog.cpp
    MainWindow.cpp
    AccountPage.cpp
    TransactionPage.cpp
    TransferPage.cpp
    ${CMAKE_SOURCE_DIR}/app/transfer/TransferOrchestrator.cpp
    ${CMAKE_SOURCE_DIR}/app/transfer/TransferPresentation.cpp
    ${CMAKE_SOURCE_DIR}/app/security/KerberosTransferService.cpp
    ${CMAKE_SOURCE_DIR}/app/data/repositories/AccountRepository.cpp
    ${CMAKE_SOURCE_DIR}/app/data/repositories/CredentialRepository.cpp
    ${CMAKE_SOURCE_DIR}/app/data/repositories/UserRepository.cpp
    ${CMAKE_SOURCE_DIR}/app/data/repositories/TransactionRepository.cpp
    ${CMAKE_SOURCE_DIR}/app/session/LoginFlowCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/app/session/SessionUiCoordinator.cpp
)

set(QT_HDRS
    LoginDialog.h
    MainWindow.h
    AccountPage.h
    TransactionPage.h
    TransferPage.h
    ${CMAKE_SOURCE_DIR}/app/session/SessionContext.h
    ${CMAKE_SOURCE_DIR}/app/session/LoginFlowCoordinator.h
    ${CMAKE_SOURCE_DIR}/app/session/SessionUiCoordinator.h
    ${CMAKE_SOURCE_DIR}/app/transfer/TransferTypes.h
    ${CMAKE_SOURCE_DIR}/app/transfer/TransferOrchestrator.h
    ${CMAKE_SOURCE_DIR}/app/transfer/TransferPresentation.h
    ${CMAKE_SOURCE_DIR}/app/security/ISecurityTransferService.h
    ${CMAKE_SOURCE_DIR}/app/security/KerberosTransferService.h
    ${CMAKE_SOURCE_DIR}/app/data/repositories/AccountRepository.h
    ${CMAKE_SOURCE_DIR}/app/data/repositories/CredentialRepository.h
    ${CMAKE_SOURCE_DIR}/app/data/repositories/UserRepository.h
    ${CMAKE_SOURCE_DIR}/app/data/repositories/TransactionRepository.h
)

qt_add_executable(client_qt WIN32
    ${QT_SRCS}
    ${QT_HDRS}
    style.qrc
    ${CMAKE_SOURCE_DIR}/nodes/client_core.cpp
)

target_include_directories(client_qt PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/common
    ${CMAKE_SOURCE_DIR}/nodes
    ${CMAKE_SOURCE_DIR}/db
)

target_compile_definitions(client_qt PRIVATE CLIENT_UI_BUILD)

target_link_libraries(client_qt PRIVATE
    Qt6::Widgets
    Qt6::Sql
    bank_common
    bank_db
)

set_target_properties(client_qt PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
