cmake_minimum_required(VERSION 3.21)
project(totp-manager VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Core Widgets Gui)

qt_standard_project_setup()

qt_add_executable(totp-manager
    src/main.cpp
    src/otp_generator.cpp
    src/main_window.cpp
    src/storage.cpp
)

target_link_libraries(totp-manager PRIVATE
    Qt6::Core
    Qt6::Widgets
    Qt6::Gui
)

install(TARGETS totp-manager RUNTIME DESTINATION ${CMAKE_INSTALL_PREFIX}/bin)
