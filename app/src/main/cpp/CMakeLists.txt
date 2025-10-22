cmake_minimum_required(VERSION 3.22.1)

project("androidnativedemo")

add_library(nativelib SHARED nativelib.c)
target_include_directories(nativelib INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(nativelib PUBLIC android log)

add_executable(nativeexe nativeexe.c)
target_link_libraries(nativeexe PUBLIC nativelib)

add_executable(nodepexe nodepexe.c)
target_include_directories(nodepexe INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})

add_library(nativejni SHARED nativejni.c)
target_link_libraries(nativejni PUBLIC android log)
