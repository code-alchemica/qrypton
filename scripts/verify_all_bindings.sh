#!/usr/bin/env bash
# Build Qrypton's Rust core & hardened C ABI, verify all 9 language bindings,
# and run a live cross-language wire interoperability test (Python -> Node.js -> Ruby).

set -euo pipefail

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/go/bin:$PATH"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "=== 1/11 Rust Core + C ABI Clippy & Tests ==="
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo build --locked --release -p qrypton-ffi

echo "=== 2/11 C11 Binding ==="
cc -std=c11 -Wall -Wextra -Werror -Iinclude bindings/c/test_qrypton.c \
  -Ltarget/release -lqrypton_ffi -Wl,-rpath,"$ROOT/target/release" \
    -o target/test_c
    ./target/test_c

    echo "=== 3/11 C++20 Binding ==="
    c++ -std=c++20 -Wall -Wextra -Werror -Iinclude -Ibindings/cpp bindings/cpp/test_qrypton.cpp \
      -Ltarget/release -lqrypton_ffi -Wl,-rpath,"$ROOT/target/release" \
        -o target/test_cpp
        ./target/test_cpp

        echo "=== 4/11 Python 3 Binding ==="
        PYTHONPATH="$ROOT/bindings/python" python3 -m unittest discover -s bindings/python/tests -v

        echo "=== 5/11 Go (cgo) Binding ==="
        (cd bindings/go && go test -v ./...)

        echo "=== 6/11 Node.js / TypeScript (N-API) Binding ==="
        NODE_INC="$(node -e "const p=require('path'); console.log(p.resolve(process.execPath, '../../include/node'))")"
        mkdir -p bindings/node/build
        if [[ "$(uname -s)" == "Darwin" ]]; then
          cc -O3 -Wall -Wextra -Werror -bundle -undefined dynamic_lookup \
              -Iinclude -I"$NODE_INC" bindings/node/native/qrypton_napi.c \
                  -Ltarget/release -lqrypton_ffi -Wl,-rpath,"$ROOT/target/release" \
                      -o bindings/node/build/qrypton.node
                      else
                        cc -O3 -Wall -Wextra -Werror -shared -fPIC \
                            -Iinclude -I"$NODE_INC" bindings/node/native/qrypton_napi.c \
                                -Ltarget/release -lqrypton_ffi -Wl,-rpath,"$ROOT/target/release" \
                                    -o bindings/node/build/qrypton.node
                                    fi
                                    node bindings/node/test/test.mjs

                                    echo "=== 7/11 Java (JNI) Binding ==="
                                    if [[ "$(uname -s)" == "Darwin" ]]; then
                                      JAVA_HOME="${JAVA_HOME:-$(/usr/libexec/java_home)}"
                                        JNI_OS="darwin"
                                          JNI_OUT="bindings/java/build/libqrypton_jni.dylib"
                                            JNI_FLAGS="-dynamiclib"
                                            else
                                              JNI_OS="linux"
                                                JNI_OUT="bindings/java/build/libqrypton_jni.so"
                                                  JNI_FLAGS="-shared -fPIC"
                                                  fi
                                                  mkdir -p bindings/java/build
                                                  cc -O3 -Wall -Wextra -Werror $JNI_FLAGS \
                                                    -Iinclude -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/$JNI_OS" \
                                                      bindings/java/native/qrypton_jni.c \
                                                        -Ltarget/release -lqrypton_ffi -Wl,-rpath,"$ROOT/target/release" \
                                                          -o "$JNI_OUT"
                                                          "$JAVA_HOME/bin/javac" -d bindings/java/build \
                                                            bindings/java/src/io/qrypton/Qrypton.java bindings/java/test/QryptonTest.java
                                                            "$JAVA_HOME/bin/java" --enable-native-access=ALL-UNNAMED \
                                                              -Djava.library.path=bindings/java/build -cp bindings/java/build QryptonTest

                                                              echo "=== 8/11 Swift Binding ==="
                                                              (cd bindings/swift && swift run QryptonCheck)

                                                              echo "=== 9/11 C# / .NET Binding ==="
                                                              dotnet run --project bindings/csharp/Qrypton.Tests/Qrypton.Tests.csproj

                                                              echo "=== 10/11 Ruby (Fiddle) Binding ==="
                                                              ruby bindings/ruby/test/test_qrypton.rb

                                                              echo "=== 11/11 Cross-Language Wire Interoperability (Python -> Node.js -> Ruby) ==="
                                                              TMPDIR_INTEROP="$(mktemp -d)"
                                                              trap 'rm -rf "$TMPDIR_INTEROP"' EXIT

                                                              # Step A: Python generates keys and seals an authenticated QRYP Suite 0x0002 envelope.
                                                              PYTHONPATH="$ROOT/bindings/python" python3 - "$TMPDIR_INTEROP" <<'PY'
                                                              import sys
                                                              from pathlib import Path
                                                              import qrypton

                                                              out = Path(sys.argv[1])
                                                              with qrypton.Rng() as rng, \
                                                                   qrypton.KemSecretKey.generate(rng) as bob_sk, \
                                                                        qrypton.SigningKey.generate(rng) as alice_sk:
                                                                            seed = bob_sk.export_seed()
                                                                                env = qrypton.seal_authenticated(
                                                                                        alice_sk, bob_sk.public_key, b"cross-lang-pqc-payload-2026", b"interop-v1", rng
                                                                                            )
                                                                                                (out / "bob_seed.bin").write_bytes(seed)
                                                                                                    (out / "alice_vk.bin").write_bytes(alice_sk.verifying_key)
                                                                                                        (out / "env.qrypton").write_bytes(env)
                                                                                                            qrypton.secure_zero(seed)
                                                                                                            print("[Interop] Python sealed Suite 0x0002 envelope (" + str(len(env)) + " bytes)")
                                                                                                            PY
                                                                                                            
                                                                                                            # Step B: Node.js opens and verifies Python's envelope, then seals a reply for Ruby.
                                                                                                            node - "$TMPDIR_INTEROP" "$ROOT/bindings/node/index.mjs" <<'JS'
                                                                                                            import assert from "node:assert/strict";
                                                                                                            import fs from "node:fs";
                                                                                                            import path from "node:path";
                                                                                                            import { pathToFileURL } from "node:url";
                                                                                                            
                                                                                                            const [dir, modPath] = process.argv.slice(2);
                                                                                                            const q = await import(pathToFileURL(modPath).href);
                                                                                                            
                                                                                                            const seed = fs.readFileSync(path.join(dir, "bob_seed.bin"));
                                                                                                            const aliceVk = fs.readFileSync(path.join(dir, "alice_vk.bin"));
                                                                                                            const env = fs.readFileSync(path.join(dir, "env.qrypton"));
                                                                                                            
                                                                                                            using bobSk = q.KemSecretKey.fromSeed(seed);
                                                                                                            const pt = q.openAuthenticated(aliceVk, bobSk, env, Buffer.from("interop-v1"));
                                                                                                            assert.equal(pt.toString("utf8"), "cross-lang-pqc-payload-2026");
                                                                                                            q.secureZero(pt);
                                                                                                            console.log("[Interop] Node.js verified & decrypted Python's envelope!");
                                                                                                            
                                                                                                            using rng = new q.Rng();
                                                                                                            using nodeSigSk = q.SigningKey.generate(rng);
                                                                                                            const reply = q.sealAuthenticated(
                                                                                                              nodeSigSk, bobSk.publicKey, Buffer.from("reply-from-nodejs-to-ruby"), Buffer.from("interop-v2"), rng
                                                                                                              );
                                                                                                              fs.writeFileSync(path.join(dir, "node_vk.bin"), nodeSigSk.verifyingKey);
                                                                                                              fs.writeFileSync(path.join(dir, "reply.qrypton"), reply);
                                                                                                              q.secureZero(seed);
                                                                                                              JS
                                                                                                              
                                                                                                              # Step C: Ruby opens and verifies Node.js's envelope using the same KEM seed.
                                                                                                              ruby - "$TMPDIR_INTEROP" "$ROOT/bindings/ruby/lib/qrypton.rb" <<'RB'
                                                                                                              require ARGV[1]
                                                                                                              dir = ARGV[0]
                                                                                                              seed = File.binread(File.join(dir, "bob_seed.bin"))
                                                                                                              node_vk = File.binread(File.join(dir, "node_vk.bin"))
                                                                                                              reply = File.binread(File.join(dir, "reply.qrypton"))
                                                                                                              
                                                                                                              bob_sk = Qrypton::KemSecretKey.from_seed(seed)
                                                                                                              begin
                                                                                                                pt = Qrypton.open_authenticated(node_vk, bob_sk, reply, "interop-v2")
                                                                                                                  raise "interop mismatch: #{pt.inspect}" unless pt == "reply-from-nodejs-to-ruby".b
                                                                                                                    puts "[Interop] Ruby verified & decrypted Node.js's envelope!"
                                                                                                                    ensure
                                                                                                                      bob_sk.close
                                                                                                                      end
                                                                                                                      RB
                                                                                                                      
                                                                                                                      echo ""
                                                                                                                      echo "ALL 10 LANGUAGES + CROSS-LANGUAGE INTEROPERABILITY PASSED!"
                                                                                                                      
