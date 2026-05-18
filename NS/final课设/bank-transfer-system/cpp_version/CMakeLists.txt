cmake_minimum_required(VERSION 3.20)
project(KerberosBankSystem LANGUAGES C CXX)

# ---- 编译选项 ----
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)

# MSVC 专属：UTF-8 源码、关闭 CRT 安全警告、警告级别 W3
if(MSVC)
    add_compile_options(/W3 /utf-8)
    add_compile_definitions(
        _CRT_SECURE_NO_WARNINGS
        _WINSOCK_DEPRECATED_NO_WARNINGS
        WIN32_LEAN_AND_MEAN
    )
endif()

# MinGW 专属
if(MINGW)
    add_compile_options(-Wall -Wno-deprecated-declarations)
    add_compile_definitions(
        _WIN32_WINNT=0x0601
        WIN32_LEAN_AND_MEAN
        _CRT_SECURE_NO_WARNINGS
    )
endif()

# ---- SQLite3 嵌入式静态库 ----
add_library(sqlite3_lib STATIC db/sqlite3.c)
target_include_directories(sqlite3_lib PUBLIC db)
# SQLite 在 Win32 下需要链接 pthread 替代品（MinGW 自带）
if(MINGW)
    target_compile_definitions(sqlite3_lib PRIVATE SQLITE_THREADSAFE=1)
endif()

# ---- db 初始化模块 ----
add_library(bank_db STATIC db/db_init.cpp db/db_ops.cpp)
target_include_directories(bank_db PUBLIC db)
target_link_libraries(bank_db PUBLIC sqlite3_lib bank_common)

# ---- 公共库（common 目录下的三个源文件） ----
add_library(bank_common STATIC
    common/config.cpp
    common/crypto.cpp
    common/protocol.cpp
)
target_include_directories(bank_common PUBLIC common)

# crypto.cpp 用到 BCryptGenRandom → 链接 Bcrypt
# crypto.cpp 用到 CryptGenRandom  → 链接 Advapi32
# 所有节点都用 Winsock2             → 链接 Ws2_32
target_link_libraries(bank_common PUBLIC
    Ws2_32
    Advapi32
    Bcrypt
)

# ---- 宏：为每个节点可执行文件统一设置属性 ----
function(add_node target_name source_file)
    add_executable(${target_name} ${source_file})
    target_include_directories(${target_name} PRIVATE common)
    target_link_libraries(${target_name} PRIVATE bank_common bank_db)
endfunction()

# ---- 四个可执行目标 ----
add_node(as_server   nodes/as_server.cpp)
add_node(tgs_server  nodes/tgs_server.cpp)
add_node(v_server    nodes/v_server.cpp)
add_node(client      nodes/client_core.cpp)

# ---- 输出目录：所有 .exe 放到 build/bin ----
foreach(target as_server tgs_server v_server client)
    set_target_properties(${target} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
endforeach()

# ---- client_ui（Win32 GUI 协议明密文演示，暂时保留） ----
# 直接将 client_core.cpp 一同编译，避免对 main() 的链接冲突
if(MSVC)
add_executable(client_ui WIN32 ui/client_ui.cpp nodes/client_core.cpp)
target_include_directories(client_ui PRIVATE common nodes)
target_compile_definitions(client_ui PRIVATE CLIENT_UI_BUILD)
target_link_libraries(client_ui PRIVATE bank_common)
set_target_properties(client_ui PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
endif()

# ---- client_qt（Qt6 GUI，Phase 2） ----
find_package(Qt6 COMPONENTS Widgets Sql QUIET
    HINTS "C:/Qt/6.8.2/mingw_64/lib/cmake")
if(Qt6_FOUND)
    message(STATUS "Qt6 found: ${Qt6_DIR}")
    set(CMAKE_AUTOMOC ON)
    set(CMAKE_AUTORCC ON)
    set(CMAKE_AUTOUIC ON)
    add_subdirectory(ui_qt)
else()
    message(STATUS "Qt6 not found, skipping client_qt target")
endif()

# ---- migrate 工具（数据迁移，一次性使用） ----
add_executable(migrate tools/migrate.cpp)
target_include_directories(migrate PRIVATE common db)
target_link_libraries(migrate PRIVATE bank_common bank_db)
set_target_properties(migrate PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# ---- 打印提示 ----
message(STATUS "Targets: as_server  tgs_server  v_server  client  migrate")
message(STATUS "Output : ${CMAKE_BINARY_DIR}/bin")
