.. _building:

Building LSQUIC
===============

This chapter consolidates the build instructions for Linux and other
Unix-like systems, Windows, and Docker.  It also describes how to build only
the library and how to build a shared library.

Dependencies
------------

Building LSQUIC requires CMake, zlib, Perl, and BoringSSL.  The example
client and server also require libevent.  The ``ls-hpack`` and ``ls-qpack``
Git submodules must be present in the source tree.

BoringSSL is not packaged with LSQUIC and must be built separately.  The
following Unix instructions use Go and CMake to build it:

.. code-block:: bash

    git clone https://boringssl.googlesource.com/boringssl
    cd boringssl
    git checkout 0.20250807.0
    cmake -DCMAKE_BUILD_TYPE=Release .
    make

Remember the BoringSSL source directory; it is used as ``$BORINGSSL`` below:

.. code-block:: bash

    BORINGSSL=$PWD

If you want to build shared BoringSSL libraries, use
``-DBUILD_SHARED_LIBS=1`` when configuring it.

Building on Linux and Unix-like systems
---------------------------------------

Get the LSQUIC source and initialize its submodules:

.. code-block:: bash

    git clone https://github.com/litespeedtech/lsquic.git
    cd lsquic
    git submodule update --init

Configure and build the static library and example programs:

.. code-block:: bash

    cmake -DLIBSSL_DIR=$BORINGSSL .
    make

Run the tests with:

.. code-block:: bash

    make test

Building only the library
~~~~~~~~~~~~~~~~~~~~~~~~~

Set ``LSQUIC_BIN`` to ``OFF`` to skip the example programs and their
libevent requirement.  Set ``LSQUIC_TESTS`` to ``OFF`` as well if unit tests
are not needed:

.. code-block:: bash

    cmake -DLIBSSL_DIR=$BORINGSSL \
          -DLSQUIC_BIN=OFF \
          -DLSQUIC_TESTS=OFF .
    make

Building a shared library
~~~~~~~~~~~~~~~~~~~~~~~~~

Set ``LSQUIC_SHARED_LIB`` to ``ON``:

.. code-block:: bash

    cmake -DLSQUIC_SHARED_LIB=1 -DLIBSSL_DIR=$BORINGSSL .
    make

Building on Windows
-------------------

The Windows build uses Visual Studio, CMake, and vcpkg.  Run the commands
from the *Developer Command Prompt for Visual Studio* rather than the
regular ``cmd.exe`` prompt.  The following instructions assume a 64-bit
static build; adjust the triplet and generator for other configurations.

Install Git, Visual Studio with the C++ workload and Windows SDK, CMake,
and vcpkg.  Set the default vcpkg triplet and install zlib and libevent:

.. code-block:: bat

    set VCPKG_DEFAULT_TRIPLET=x64-windows-static
    vcpkg install zlib:x64-windows-static
    vcpkg install libevent:x64-windows-static
    vcpkg integrate install

Clone and build BoringSSL for the desired configuration.  For example, for
a Debug build with assembly disabled:

.. code-block:: bat

    git clone https://boringssl.googlesource.com/boringssl
    cd boringssl
    cmake -DCMAKE_GENERATOR_PLATFORM=x64 --config Debug ^
          -DBUILD_SHARED_LIBS=OFF -DOPENSSL_NO_ASM=1 .
    msbuild ALL_BUILD.vcxproj
    set boringssl=%cd%

Repeat the CMake and build steps with ``Release`` for a release build if
needed.

Clone LSQUIC and initialize its submodules:

.. code-block:: bat

    git clone https://github.com/litespeedtech/lsquic.git --recurse-submodules
    cd lsquic

Configure LSQUIC.  Replace ``c:/tools/vcpkg`` with the vcpkg installation
used on the build machine:

.. code-block:: bat

    cmake -DCMAKE_GENERATOR_PLATFORM=x64 -DBUILD_SHARED_LIBS=OFF ^
          -DVCPKG_TARGET_TRIPLET=x64-windows-static ^
          -DCMAKE_BUILD_TYPE=Debug ^
          -DCMAKE_TOOLCHAIN_FILE=c:/tools/vcpkg/scripts/buildsystems/vcpkg.cmake ^
          -DLIBSSL_DIR=%boringssl% .

Build everything:

.. code-block:: bat

    msbuild ALL_BUILD.vcxproj

``http_client.exe`` is produced in the ``Debug`` or ``Release`` directory.
For a Debug build, run the tests with:

.. code-block:: bat

    msbuild RUN_TESTS.vcxproj

Building with Docker
--------------------

The library and the example client and server can be built in a Docker
image.  Initialize the submodules first:

.. code-block:: bash

    cd lsquic
    git submodule update --init
    docker build -t lsquic .

Then run the examples from the container.  For example:

.. code-block:: bash

    sudo docker run -it --rm lsquic http_client \
        -s www.google.com -p / -o version=h3
    sudo docker run -p 12345:12345/udp \
        -v /path/to/certs:/mnt/certs -it --rm lsquic http_server \
        -c www.example.com,/mnt/certs/chain,/mnt/certs/key
