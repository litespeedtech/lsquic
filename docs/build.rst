Building LSQUIC
===============

This chapter describes how to build LSQUIC on Linux, Windows, and with Docker,
and how to build only the library or a shared library.

Requirements
------------

To build LSQUIC you need CMake, zlib, and BoringSSL. The example programs also
need libevent for the event loop, and building BoringSSL requires Go.

Building BoringSSL
------------------

BoringSSL is not packaged, so build it first:

.. code-block:: sh

   git clone https://boringssl.googlesource.com/boringssl
   cd boringssl
   git checkout 0.20250807.0
   cmake . && make

Remember the BoringSSL source directory:

.. code-block:: sh

   BORINGSSL=$PWD

For an optimized build use ``cmake -DCMAKE_BUILD_TYPE=Release . && make``. To
build BoringSSL as a shared library, which is required when LSQUIC itself is
built as a shared library, use ``cmake -DBUILD_SHARED_LIBS=1 . && make``.

Building on Linux
-----------------

Get the LSQUIC sources and initialize the submodules:

.. code-block:: sh

   git clone https://github.com/litespeedtech/lsquic.git
   cd lsquic
   git submodule update --init

Build LSQUIC statically:

.. code-block:: sh

   cmake -DLIBSSL_DIR=$BORINGSSL .
   make

Then run the tests with ``make test``.

Building only the library
-------------------------

The example binaries and unit tests can be disabled. This also avoids requiring
libevent:

.. code-block:: sh

   cmake -DLSQUIC_BIN=OFF -DLSQUIC_TESTS=OFF -DLIBSSL_DIR=$BORINGSSL .
   make

Building a shared library
-------------------------

Build BoringSSL with ``-DBUILD_SHARED_LIBS=1`` first, then configure LSQUIC with
``LSQUIC_SHARED_LIB`` enabled:

.. code-block:: sh

   cmake -DLSQUIC_SHARED_LIB=1 -DLIBSSL_DIR=$BORINGSSL .
   make

Building with Docker
--------------------

Initialize the submodules, build the image, and run the example client or
server:

.. code-block:: sh

   cd lsquic
   git submodule update --init
   docker build -t lsquic .
   sudo docker run -it --rm lsquic http_client -s www.google.com -p / -o version=h3
   sudo docker run -p 12345:12345/udp -v /path/to/certs:/mnt/certs -it --rm lsquic http_server -c www.example.com,/mnt/certs/chain,/mnt/certs/key

Building on Windows
-------------------

Building on Windows requires Visual Studio with the Windows SDK and C++ tools,
CMake, vcpkg, and Git. Use the *Developer Command Prompt for Visual Studio*
rather than a regular ``cmd.exe``. A full walkthrough is maintained in
``BUILD-WINDOWS.md`` in the source distribution; in short:

1. Install zlib and libevent with vcpkg (for example
   ``vcpkg install zlib:x64-windows-static libevent:x64-windows-static``) and run
   ``vcpkg integrate install``.
2. Clone and build BoringSSL for the same architecture, for example with
   ``cmake -DCMAKE_GENERATOR_PLATFORM=x64 -DBUILD_SHARED_LIBS=OFF -DOPENSSL_NO_ASM=1 .``
   followed by ``msbuild ALL_BUILD.vcxproj``.
3. Configure LSQUIC with the vcpkg toolchain file and the BoringSSL directory,
   then build:

.. code-block:: bat

   cmake -DCMAKE_GENERATOR_PLATFORM=x64 -DBUILD_SHARED_LIBS=OFF ^
        -DVCPKG_TARGET_TRIPLET=x64-windows-static -DCMAKE_BUILD_TYPE=Debug ^
        -DCMAKE_TOOLCHAIN_FILE=c:/tools/vcpkg/scripts/buildsystems/vcpkg.cmake ^
        -DLIBSSL_DIR=%boringssl% .
   msbuild ALL_BUILD.vcxproj

``http_client.exe`` is written to the ``Debug`` or ``Release`` directory. Run
the tests with ``msbuild RUN_TESTS.vcxproj``.
