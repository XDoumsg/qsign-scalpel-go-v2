cmake_minimum_required(VERSION 3.15)
project(unicorn_native)


# 交叉编译基础设置
set(CMAKE_SYSTEM_NAME "" CACHE STRING "目标操作系统（Darwin/Linux/Windows）")
set(CMAKE_SYSTEM_PROCESSOR "" CACHE STRING "目标处理器架构（arm64/x86_64）")

# 自动检测目标平台
if (NOT CMAKE_SYSTEM_NAME)
    set(CMAKE_SYSTEM_NAME ${CMAKE_HOST_SYSTEM_NAME})
endif ()
if (NOT CMAKE_SYSTEM_PROCESSOR)
    set(CMAKE_SYSTEM_PROCESSOR ${CMAKE_HOST_SYSTEM_PROCESSOR})
endif ()

# 处理 macOS 架构
if (APPLE)
    # 统一架构命名规范
    if (CMAKE_SYSTEM_PROCESSOR STREQUAL "arm64")
        set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING "目标架构")
    else ()
        set(CMAKE_OSX_ARCHITECTURES "x86_64" CACHE STRING "目标架构")
    endif ()
endif ()

# 查找 JNI 包
find_package(JNI REQUIRED)
if (NOT JNI_FOUND)
    message(FATAL_ERROR "JNI 未找到，请确保 JDK 安装正确且 JAVA_HOME 环境变量已设置。")
endif ()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)


add_subdirectory(unicorn)

# 定义动态库目标
add_library(unicorn_native SHARED
        binding/unicorn.c
        binding/sample_arm.c
        binding/sample_arm64.c
        binding/hook.c
)

# 设置编译选项
target_compile_options(unicorn_native PRIVATE
        $<$<PLATFORM_ID:Darwin>:-fPIC>
        -O2
        -g
        -DDYNARMIC_MASTER
        -DDYNARMIC_EXPORTS  # 新增：启用符号导出
)
set_target_properties(${PROJECT_NAME} PROPERTIES
        LIBRARY_OUTPUT_DIRECTORY "${OUTPUT_DIR}"
        OUTPUT_NAME "${OUTPUT_NAME}"
)


target_link_libraries(unicorn_native PRIVATE unicorn)
# 包含目录
target_include_directories(unicorn_native PRIVATE
        unicorn/include
        include
        ${JNI_INCLUDE_DIRS}
)
