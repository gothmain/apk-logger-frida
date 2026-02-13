Java.perform(function() {
    console.log("\n" + " ".repeat(80));
    console.log("starting...");
    console.log("time: " + new Date());

    //ssl bypass
    console.log("ssl bypass...");
    try {
        var TrustManager = Java.use('javax.net.ssl.TrustManager');
        var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        var HostnameVerifier = Java.use('javax.net.ssl.HostnameVerifier');
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        var CustomTrustManager = Java.registerClass({
            name: 'com.frida.CustomTrustManager',
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function(chain, authType) {
                    console.log("checkClientTrusted");
                },
                checkServerTrusted: function(chain, authType) {
                    console.log("checkServerTrusted");
                    if (chain && chain.length > 0) {
                        console.log("ok");
                    }
                },
                getAcceptedIssuers: function() {
                    console.log("getAcceptedIssuers");
                    return [];
                }
            }
        });

        var customTrustManager = CustomTrustManager.$new();

        SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom').implementation = function(keyManagers, trustManagers, secureRandom) {
            console.log("SSLContext.init intercepted - replacing TrustManager");
            var newTrustManagers = [customTrustManager];
            console.log("custom TrustManager accepting all certificates installed");
            return this.init(keyManagers, newTrustManagers, secureRandom);
        };

        var AllowAllHostnameVerifier = Java.registerClass({
            name: 'com.frida.AllowAllHostnameVerifier',
            implements: [HostnameVerifier],
            methods: {
                verify: function(hostname, session) {
                    console.log("HostnameVerifier.verify: " + hostname + " -> true (all hosts allowed)");
                    return true;
                }
            }
        });

        var allowAllVerifier = AllowAllHostnameVerifier.$new();

        var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
        HttpsURLConnection.setDefaultHostnameVerifier.implementation = function(verifier) {
            console.log("setDefaultHostnameVerifier intercepted - setting verifier that accepts all hosts");
            return this.setDefaultHostnameVerifier(allowAllVerifier);
        };

        HttpsURLConnection.setHostnameVerifier.implementation = function(verifier) {
            console.log("setHostnameVerifier intercepted - setting verifier that accepts all hosts");
            return this.setHostnameVerifier(allowAllVerifier);
        };

        console.log("ssl bypass ok");
    } catch (e) {
        console.log("ssl bypass error: " + e);
    }

    console.log("\nnetwork: initializing...");

    //okhttp3
    try {
        var OkHttpClient = Java.use('okhttp3.OkHttpClient');
        var Request = Java.use('okhttp3.Request');
        var Response = Java.use('okhttp3.Response');
        var Call = Java.use('okhttp3.Call');
        var RealCall = Java.use('okhttp3.RealCall');

        RealCall.execute.implementation = function() {
            var request = this.request();
            logOkHttpRequest(request);
            var response = this.execute();
            logOkHttpResponse(response);
            return response;
        };

        RealCall.enqueue.implementation = function(callback) {
            var request = this.request();
            logOkHttpRequest(request);

            var Callback = Java.use('okhttp3.Callback');
            var callbackWrapper = Java.registerClass({
                name: 'com.frida.OkHttpCallbackWrapper',
                implements: [Callback],
                methods: {
                    onFailure: function(call, e) {
                        console.log("\nokhttp: request failed");
                        console.log("okhttp: error: " + e.toString());
                        if (e.getCause) console.log("okhttp: cause: " + e.getCause());
                        if (e.getMessage) console.log("okhttp: message: " + e.getMessage());
                        callback.onFailure(call, e);
                    },
                    onResponse: function(call, response) {
                        logOkHttpResponse(response);
                        callback.onResponse(call, response);
                    }
                }
            });

            return this.enqueue(callbackWrapper.$new());
        };

        function logOkHttpRequest(request) {
            try {
                console.log("\n" + " ".repeat(80));
                console.log("okhttp: outgoing request");
                console.log(" ".repeat(80));

                var method = request.method();
                var url = request.url().toString();
                console.log("okhttp: method: " + method);
                console.log("okhttp: url: " + url);

                var headers = request.headers();
                if (headers && headers.size() > 0) {
                    console.log("\nokhttp: request headers:");
                    console.log("-".repeat(40));
                    for (var i = 0; i < headers.size(); i++) {
                        var name = headers.name(i);
                        var value = headers.value(i);
                        console.log("  " + name + ": " + value);
                    }
                } else {
                    console.log("\nokhttp: request headers: none");
                }

                var body = request.body();
                if (body) {
                    console.log("\nokhttp: request body:");
                    console.log("-".repeat(40));
                    try {
                        console.log("okhttp: content type: " + body.contentType());
                        console.log("okhttp: size: " + body.contentLength() + " bytes");
                        try {
                            var buffer = Java.array('byte', []);
                            var contentLength = body.contentLength();
                            if (contentLength > 0) {
                                console.log("okhttp: data present, size: " + contentLength + " bytes");
                            }
                        } catch (e) {
                            console.log("okhttp: request body: (binary data or encrypted)");
                        }
                    } catch (e) {
                        console.log("okhttp: error reading request body: " + e);
                    }
                }
                console.log(" ".repeat(80));
            } catch (e) {
                console.log("okhttp: error logging request: " + e);
            }
        }

        function logOkHttpResponse(response) {
            try {
                console.log("\n" + " ".repeat(80));
                console.log("okhttp: incoming response");
                console.log(" ".repeat(80));

                var code = response.code();
                var message = response.message();
                console.log("okhttp: response code: " + code + " (" + message + ")");
                console.log("okhttp: protocol: " + response.protocol());

                var headers = response.headers();
                if (headers && headers.size() > 0) {
                    console.log("\nokhttp: response headers:");
                    console.log("-".repeat(40));
                    for (var i = 0; i < headers.size(); i++) {
                        var name = headers.name(i);
                        var value = headers.value(i);
                        console.log("  " + name + ": " + value);
                    }
                } else {
                    console.log("\nokhttp: response headers: none");
                }

                var body = response.body();
                if (body) {
                    console.log("\nokhttp: response body:");
                    console.log("-".repeat(40));
                    try {
                        var contentLength = body.contentLength();
                        console.log("okhttp: size: " + contentLength + " bytes");
                        console.log("okhttp: content type: " + body.contentType());
                        try {
                            var source = body.source();
                            if (source) {
                                console.log("okhttp: response body available");
                            }
                        } catch (e) {
                            console.log("okhttp: response body: (binary data or encrypted)");
                        }
                    } catch (e) {
                        console.log("okhttp: error reading response body: " + e);
                    }
                }
                console.log(" ".repeat(80));
            } catch (e) {
                console.log("okhttp: error logging response: " + e);
            }
        }

        console.log("okhttp: ok");
    } catch (e) {
        console.log("okhttp: not found or error: " + e);
    }

    //httpurlconnection
    try {
        var HttpURLConnection = Java.use('java.net.HttpURLConnection');
        var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');

        HttpURLConnection.connect.implementation = function() {
            logHttpURLConnection(this);
            return this.connect();
        };

        HttpURLConnection.getInputStream.implementation = function() {
            var stream = this.getInputStream();
            logHttpURLResponse(this);
            return stream;
        };

        HttpURLConnection.getErrorStream.implementation = function() {
            var stream = this.getErrorStream();
            if (stream) {
                console.log("\nhttpurl: error stream");
                logHttpURLResponse(this);
            }
            return stream;
        };

        function logHttpURLConnection(conn) {
            try {
                console.log("\n" + " ".repeat(80));
                console.log("httpurl: outgoing request");
                console.log(" ".repeat(80));

                console.log("httpurl: url: " + conn.getURL());
                console.log("httpurl: method: " + conn.getRequestMethod());
                console.log("httpurl: uses https: " + (conn instanceof HttpsURLConnection));

                try {
                    console.log("httpurl: connect timeout: " + conn.getConnectTimeout() + " ms");
                    console.log("httpurl: read timeout: " + conn.getReadTimeout() + " ms");
                } catch (e) {}

                var headers = conn.getRequestProperties();
                if (headers && !headers.isEmpty()) {
                    console.log("\nhttpurl: request headers:");
                    console.log("-".repeat(40));
                    var iterator = headers.keySet().iterator();
                    while (iterator.hasNext()) {
                        var key = iterator.next();
                        var value = headers.get(key);
                        console.log("  " + key + ": " + value);
                    }
                }
                console.log(" ".repeat(80));
            } catch (e) {
                console.log("httpurl: error logging request: " + e);
            }
        }

        function logHttpURLResponse(conn) {
            try {
                console.log("\n" + " ".repeat(80));
                console.log("httpurl: incoming response");
                console.log(" ".repeat(80));

                try {
                    var code = conn.getResponseCode();
                    var message = conn.getResponseMessage();
                    console.log("httpurl: response code: " + code + " (" + message + ")");
                } catch (e) {
                    console.log("httpurl: response code: error (" + e + ")");
                }

                try {
                    console.log("httpurl: content length: " + conn.getContentLength() + " bytes");
                    console.log("httpurl: content type: " + conn.getContentType());
                    console.log("httpurl: content encoding: " + conn.getContentEncoding());
                } catch (e) {}

                var headerFields = conn.getHeaderFields();
                if (headerFields && !headerFields.isEmpty()) {
                    console.log("\nhttpurl: response headers:");
                    console.log("-".repeat(40));
                    var iterator = headerFields.keySet().iterator();
                    while (iterator.hasNext()) {
                        var key = iterator.next();
                        if (key) {
                            var value = headerFields.get(key);
                            console.log("  " + key + ": " + value);
                        }
                    }
                }
                console.log(" ".repeat(80) + "\n");
            } catch (e) {
                console.log("httpurl: error logging response: " + e);
            }
        }

        console.log("httpurl: ok");
    } catch (e) {
        console.log("httpurl: error: " + e);
    }

    //ssl and tls
    try {
        var SSLSocket = Java.use('javax.net.ssl.SSLSocket');
        var SSLSocketFactory = Java.use('javax.net.ssl.SSLSocketFactory');

        SSLSocket.startHandshake.implementation = function() {
            console.log("\n" + " ".repeat(80));
            console.log("handshake start");
            console.log(" ".repeat(80));

            try {
                var session = this.getSession();
                console.log("session id: " + session.getId());
                console.log("cipher suite: " + session.getCipherSuite());
                console.log("protocol: " + session.getProtocol());
                console.log("peer host: " + session.getPeerHost());
                console.log("peer port: " + session.getPeerPort());

                try {
                    console.log("server certificates:");
                    var certs = session.getPeerCertificates();
                    for (var i = 0; i < certs.length; i++) {
                        console.log("  certificate " + (i + 1) + ": " + certs[i]);
                    }
                } catch (e) {}

                console.log("enabled protocols: " + this.getEnabledProtocols());
                console.log("enabled cipher suites: " + this.getEnabledCipherSuites());
            } catch (e) {
                console.log("error getting info: " + e);
            }

            return this.startHandshake();
        };

        var SSLSession = Java.use('javax.net.ssl.SSLSession');
        SSLSession.getCipherSuite.implementation = function() {
            var suite = this.getCipherSuite();
            console.log("\ncipher suite used: " + suite);
            return suite;
        };

        SSLSession.getProtocol.implementation = function() {
            var protocol = this.getProtocol();
            console.log("protocol used: " + protocol);
            return protocol;
        };

        try {
            var Cipher = Java.use('javax.crypto.Cipher');
            Cipher.init.overload('int', 'java.security.Key', 'java.security.AlgorithmParameters').implementation = function(opmode, key, params) {
                console.log("\n" + " ".repeat(80));
                console.log("cipher.init");
                console.log(" ".repeat(80));

                var mode = opmode == 1 ? "encryption" : "decryption";
                console.log("mode: " + mode + " (" + opmode + ")");
                console.log("algorithm: " + key.getAlgorithm());
                console.log("key format: " + key.getFormat());

                try {
                    var encoded = key.getEncoded();
                    if (encoded) {
                        console.log("key size: " + encoded.length + " bytes");
                        console.log("key (hex):");
                        printHexDump(encoded, 0, encoded.length);
                        console.log("key (base64):");
                        console.log(base64Encode(encoded));
                    }
                } catch (e) {
                    console.log("could not get encoded key: " + e);
                }

                if (params) {
                    console.log("parameters: " + params.toString());
                    try {
                        var ivSpec = Java.cast(params, Java.use('javax.crypto.spec.IvParameterSpec'));
                        if (ivSpec) {
                            var iv = ivSpec.getIV();
                            console.log("iv (hex):");
                            printHexDump(iv, 0, iv.length);
                        }
                    } catch (e) {}
                }

                return this.init(opmode, key, params);
            };

            Cipher.doFinal.overload('[B').implementation = function(input) {
                console.log("\n" + " ".repeat(80));
                console.log("cipher.dofinal");
                console.log(" ".repeat(80));

                console.log("input data: " + input.length + " bytes");
                if (input.length > 0) {
                    console.log("input data (hex):");
                    printHexDump(input, 0, input.length);
                    console.log("input data (base64):");
                    console.log(base64Encode(input));
                }

                var result = this.doFinal(input);

                console.log("result: " + result.length + " bytes");
                if (result.length > 0) {
                    console.log("result (hex):");
                    printHexDump(result, 0, result.length);
                    console.log("result (base64):");
                    console.log(base64Encode(result));
                }
                console.log(" ".repeat(80));

                return result;
            };

            Cipher.update.overload('[B', 'int', 'int').implementation = function(input, offset, len) {
                console.log("\ncipher.update");
                console.log("input data: offset=" + offset + ", len=" + len + " bytes");
                if (len > 0) {
                    var data = Java.array('byte', input.slice(offset, offset + len));
                    console.log("data (first 256 bytes):");
                    printHexDump(data, 0, Math.min(data.length, 256));
                }
                return this.update(input, offset, len);
            };

        } catch (e) {
            console.log("could not intercept cipher: " + e);
        }

        console.log("ssl/tls: ok");
    } catch (e) {
        console.log("ssl/tls: error: " + e);
    }

    console.log("\nfile: initializing...");

    try {
        var FileInputStream = Java.use('java.io.FileInputStream');
        FileInputStream.$init.overload('java.io.File').implementation = function(file) {
            console.log("\n" + " ".repeat(80));
            console.log("file: opening for reading");
            console.log(" ".repeat(80));

            try {
                console.log("file: absolute path: " + file.getAbsolutePath());
                console.log("file: canonical path: " + file.getCanonicalPath());
                console.log("file: parent: " + file.getParent());
                console.log("file: name: " + file.getName());
                console.log("file: size: " + file.length() + " bytes");
                console.log("file: last modified: " + new Date(file.lastModified()));
                console.log("file: readable: " + file.canRead());
                console.log("file: executable: " + file.canExecute());
            } catch (e) {
                console.log("file: error getting info: " + e);
            }

            return this.$init(file);
        };

        FileInputStream.read.overload('[B').implementation = function(buffer) {
            var bytesRead = this.read(buffer);
            if (bytesRead > 0) {
                console.log("\nfile: reading: " + bytesRead + " bytes");
                var data = Java.array('byte', buffer.slice(0, bytesRead));
                console.log("file: data (hex, first 1024 bytes):");
                printHexDump(data, 0, Math.min(data.length, 1024));
                console.log("file: data (base64):");
                console.log(base64Encode(data));
            }
            return bytesRead;
        };

        var FileOutputStream = Java.use('java.io.FileOutputStream');
        FileOutputStream.$init.overload('java.io.File').implementation = function(file) {
            console.log("\n" + " ".repeat(80));
            console.log("file: opening for writing");
            console.log(" ".repeat(80));

            try {
                console.log("file: absolute path: " + file.getAbsolutePath());
                console.log("file: canonical path: " + file.getCanonicalPath());
                console.log("file: parent: " + file.getParent());
                console.log("file: name: " + file.getName());

                if (file.exists()) {
                    console.log("file: exists, size: " + file.length() + " bytes");
                    console.log("file: last modified: " + new Date(file.lastModified()));
                } else {
                    console.log("file: will be created");
                }
            } catch (e) {
                console.log("file: error getting info: " + e);
            }

            return this.$init(file);
        };

        FileOutputStream.write.overload('[B').implementation = function(buffer) {
            console.log("\nfile: writing: " + buffer.length + " bytes");
            if (buffer.length > 0) {
                console.log("file: data (hex, first 1024 bytes):");
                printHexDump(buffer, 0, Math.min(buffer.length, 1024));
                console.log("file: data (base64):");
                console.log(base64Encode(buffer));
            }
            return this.write(buffer);
        };

        FileOutputStream.write.overload('[B', 'int', 'int').implementation = function(buffer, offset, len) {
            console.log("\nfile: writing: offset=" + offset + ", len=" + len + " bytes");
            if (len > 0 && len <= 1024) {
                var data = Java.array('byte', buffer.slice(offset, offset + len));
                console.log("file: data (hex):");
                printHexDump(data, 0, data.length);
            } else if (len > 1024) {
                console.log("file: too large (" + len + " bytes)");
            }
            return this.write(buffer, offset, len);
        };

        var File = Java.use('java.io.File');
        File.delete.implementation = function() {
            console.log("\n" + " ".repeat(80));
            console.log("file: deleting");
            console.log(" ".repeat(80));

            try {
                console.log("file: path: " + this.getAbsolutePath());
                console.log("file: size: " + this.length() + " bytes");
                console.log("file: exists: " + this.exists());
            } catch (e) {
                console.log("file: error getting info: " + e);
            }

            return this.delete();
        };

        File.createNewFile.implementation = function() {
            console.log("\nfile: creating new file");
            console.log("file: path: " + this.getAbsolutePath());
            return this.createNewFile();
        };

        File.mkdir.implementation = function() {
            console.log("\nfile: creating directory");
            console.log("file: path: " + this.getAbsolutePath());
            return this.mkdir();
        };

        File.mkdirs.implementation = function() {
            console.log("\nfile: creating directories");
            console.log("file: path: " + this.getAbsolutePath());
            return this.mkdirs();
        };

        console.log("file: ok");
    } catch (e) {
        console.log("file: error: " + e);
    }

    console.log("\nprocess: initializing...");

    try {
        var ProcessBuilder = Java.use('java.lang.ProcessBuilder');

        ProcessBuilder.start.implementation = function() {
            console.log("\n" + " ".repeat(80));
            console.log("process: starting external process");
            console.log(" ".repeat(80));

            var command = this.command();
            if (command) {
                console.log("process: full command:");
                for (var i = 0; i < command.size(); i++) {
                    console.log("  [" + i + "]: " + command.get(i));
                }
            }

            var environment = this.environment();
            if (environment && !environment.isEmpty()) {
                console.log("\nprocess: environment variables:");
                console.log("-".repeat(40));
                var iterator = environment.keySet().iterator();
                while (iterator.hasNext()) {
                    var key = iterator.next();
                    var value = environment.get(key);
                    console.log("  " + key + "=" + value);
                }
            }

            var directory = this.directory();
            if (directory) {
                console.log("\nprocess: working dir: " + directory.getAbsolutePath());
            }

            console.log("process: redirect input: " + this.redirectInput());
            console.log("process: redirect output: " + this.redirectOutput());
            console.log("process: redirect error: " + this.redirectError());

            return this.start();
        };

        var Process = Java.use('java.lang.Process');
        Process.destroy.implementation = function() {
            console.log("\nprocess: terminating");
            return this.destroy();
        };

        Process.exitValue.implementation = function() {
            var value = this.exitValue();
            console.log("\nprocess: exit code: " + value);
            return value;
        };

        var Runtime = Java.use('java.lang.Runtime');
        Runtime.exec.overload('[Ljava.lang.String;').implementation = function(cmdarray) {
            console.log("\n" + " ".repeat(80));
            console.log("process: runtime.exec (array)");
            console.log(" ".repeat(80));

            var cmdString = "";
            for (var i = 0; i < cmdarray.length; i++) {
                cmdString += cmdarray[i];
                if (i < cmdarray.length - 1) cmdString += " ";
            }
            console.log("process: full command: " + cmdString);

            for (var i = 0; i < cmdarray.length; i++) {
                console.log("  [" + i + "]: " + cmdarray[i]);
            }

            return this.exec(cmdarray);
        };

        Runtime.exec.overload('java.lang.String').implementation = function(command) {
            console.log("\n" + " ".repeat(80));
            console.log("process: runtime.exec (string)");
            console.log(" ".repeat(80));
            console.log("process: command: " + command);
            return this.exec(command);
        };

        console.log("process: ok");
    } catch (e) {
        console.log("process: error: " + e);
    }

    /*
    //native
    try {
        var RegisterNatives = Module.findExportByName("libart.so", "_ZN3art3JNI15RegisterNativesEP7_JNIEnvP7_jclassPK15JNINativeMethodi");
        if (RegisterNatives) {
            Interceptor.attach(RegisterNatives, {
                onEnter: function(args) {
                    console.log("\n" + " ".repeat(80));
                    console.log("native: registering native methods");
                    console.log(" ".repeat(80));

                    var jclass = args[1];
                    var methods = ptr(args[2]);
                    var count = parseInt(args[3]);

                    console.log("native: class: " + jclass);
                    console.log("native: method count: " + count);
                    console.log("\nnative: registered methods:");
                    console.log("-".repeat(40));

                    for (var i = 0; i < count; i++) {
                        var methodOffset = i * Process.pointerSize * 3;
                        var namePtr = methods.add(methodOffset).readPointer();
                        var sigPtr = methods.add(methodOffset + Process.pointerSize).readPointer();
                        var fnPtr = methods.add(methodOffset + Process.pointerSize * 2).readPointer();

                        var name = namePtr.readCString();
                        var signature = sigPtr.readCString();

                        console.log("\n  method #" + (i + 1) + ":");
                        console.log("    name: " + name);
                        console.log("    signature: " + signature);
                        console.log("    address: " + fnPtr);

                        var module = Process.findModuleByAddress(fnPtr);
                        if (module) {
                            console.log("    module: " + module.name);
                            console.log("    offset: 0x" + (fnPtr.sub(module.base)).toString(16));
                        }
                    }
                }
            });
        }

        var nativeFuncs = [
            "open", "read", "write", "close", "mmap", "munmap",
            "connect", "send", "recv", "socket"
        ];

        nativeFuncs.forEach(function(funcName) {
            try {
                var funcPtr = Module.findExportByName(null, funcName);
                if (funcPtr) {
                    Interceptor.attach(funcPtr, {
                        onEnter: function(args) {
                            console.log("\n" + " ".repeat(80));
                            console.log("native: syscall: " + funcName.toUpperCase());
                            console.log(" ".repeat(80));

                            if (funcName === "open") {
                                var path = Memory.readCString(args[0]);
                                console.log("native: path: " + path);
                                console.log("native: flags: 0x" + args[1].toString(16));
                                console.log("native: mode: 0o" + args[2].toString(8));
                            }
                            else if (funcName === "read" || funcName === "write") {
                                console.log("native: fd: " + args[0]);
                                console.log("native: buffer: " + args[1]);
                                console.log("native: size: " + args[2] + " bytes");

                                if (funcName === "write" && args[2] > 0) {
                                    var data = Memory.readByteArray(args[1], parseInt(args[2]));
                                    console.log("native: data to write (hex, first 256 bytes):");
                                    printHexDump(data, 0, Math.min(data.length, 256));
                                }
                            }
                            else if (funcName === "mmap") {
                                console.log("native: addr: " + args[0]);
                                console.log("native: length: " + args[1] + " bytes");
                                console.log("native: prot: 0x" + args[2].toString(16));
                                console.log("native: flags: 0x" + args[3].toString(16));
                                console.log("native: fd: " + args[4]);
                                console.log("native: offset: 0x" + args[5].toString(16));
                            }
                            else if (funcName === "connect") {
                                console.log("native: sockfd: " + args[0]);
                                console.log("native: addr: " + args[1]);
                                console.log("native: addrlen: " + args[2]);
                            }
                            else if (funcName === "send" || funcName === "recv") {
                                console.log("native: sockfd: " + args[0]);
                                console.log("native: buf: " + args[1]);
                                console.log("native: len: " + args[2] + " bytes");
                                console.log("native: flags: 0x" + args[3].toString(16));

                                if (funcName === "send" && args[2] > 0) {
                                    var data = Memory.readByteArray(args[1], parseInt(args[2]));
                                    console.log("native: sent data (hex, first 256 bytes):");
                                    printHexDump(data, 0, Math.min(data.length, 256));
                                }
                            }
                        },
                        onLeave: function(retval) {
                            if (funcName === "open" || funcName === "socket") {
                                console.log("native: result: " + retval + " (fd)");
                            } else if (funcName === "read" || funcName === "write" ||
                                funcName === "send" || funcName === "recv") {
                                console.log("native: result: " + retval + " bytes");

                                if ((funcName === "read" || funcName === "recv") && retval > 0) {
                                    var buf = this.context.r1;
                                    var data = Memory.readByteArray(buf, parseInt(retval));
                                    console.log("native: read data (hex, first 256 bytes):");
                                    printHexDump(data, 0, Math.min(data.length, 256));
                                }
                            } else {
                                console.log("native: result: " + retval);
                            }
                        }
                    });
                }
            } catch (e) {
                console.log("native: error intercepting " + funcName + ": " + e);
            }
        });

        console.log("native: ok");
    } catch (e) {
        console.log("native: error: " + e);
    }
    */

    //crypt
    try {
        var KeyGenerator = Java.use('javax.crypto.KeyGenerator');
        KeyGenerator.generateKey.implementation = function() {
            var key = this.generateKey();
            console.log("\n" + " ".repeat(80));
            console.log("key generation");
            console.log(" ".repeat(80));

            console.log("algorithm: " + key.getAlgorithm());
            console.log("format: " + key.getFormat());

            var encoded = key.getEncoded();
            if (encoded) {
                console.log("key size: " + encoded.length + " bytes");
                console.log("key (hex):");
                printHexDump(encoded, 0, encoded.length);
                console.log("key (base64):");
                console.log(base64Encode(encoded));
            }

            return key;
        };

        var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
        SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(keyData, algorithm) {
            console.log("\n" + " ".repeat(80));
            console.log("creating secretkeyspec");
            console.log(" ".repeat(80));

            console.log("algorithm: " + algorithm);
            console.log("key size: " + keyData.length + " bytes");

            if (keyData.length > 0) {
                console.log("key (hex):");
                printHexDump(keyData, 0, keyData.length);
                console.log("key (base64):");
                console.log(base64Encode(keyData));
            }

            return this.$init(keyData, algorithm);
        };

        var IvParameterSpec = Java.use('javax.crypto.spec.IvParameterSpec');
        IvParameterSpec.$init.overload('[B').implementation = function(iv) {
            console.log("\n" + " ".repeat(80));
            console.log("creating ivparameterspec");
            console.log(" ".repeat(80));

            console.log("iv size: " + iv.length + " bytes");
            if (iv.length > 0) {
                console.log("iv (hex):");
                printHexDump(iv, 0, iv.length);
                console.log("iv (base64):");
                console.log(base64Encode(iv));
            }

            return this.$init(iv);
        };

        var MessageDigest = Java.use('java.security.MessageDigest');
        MessageDigest.digest.overload('[B').implementation = function(input) {
            console.log("\n" + " ".repeat(80));
            console.log("hash computation");
            console.log(" ".repeat(80));

            console.log("algorithm: " + this.getAlgorithm());
            console.log("provider: " + this.getProvider());

            if (input && input.length > 0) {
                console.log("input data: " + input.length + " bytes");
                console.log("input data (hex, first 256 bytes):");
                printHexDump(input, 0, Math.min(input.length, 256));
            }

            var result = this.digest(input);

            console.log("hash result: " + result.length + " bytes");
            if (result.length > 0) {
                console.log("hash (hex):");
                printHexDump(result, 0, result.length);
                console.log("hash (base64):");
                console.log(base64Encode(result));
            }
            console.log(" ".repeat(80));

            return result;
        };

        var Mac = Java.use('javax.crypto.Mac');
        Mac.doFinal.overload('[B').implementation = function(input) {
            console.log("\n" + " ".repeat(80));
            console.log("mac computation");
            console.log(" ".repeat(80));

            console.log("algorithm: " + this.getAlgorithm());
            console.log("provider: " + this.getProvider());

            if (input && input.length > 0) {
                console.log("input data: " + input.length + " bytes");
                console.log("input data (hex, first 256 bytes):");
                printHexDump(input, 0, Math.min(input.length, 256));
            }

            var result = this.doFinal(input);

            console.log("mac result: " + result.length + " bytes");
            if (result.length > 0) {
                console.log("mac (hex):");
                printHexDump(result, 0, result.length);
                console.log("mac (base64):");
                console.log(base64Encode(result));
            }
            console.log(" ".repeat(80));

            return result;
        };

        console.log("ok");
    } catch (e) {
        console.log("error: " + e);
    }

    // shit doesnt work
    /*
    console.log("\nsql...");
    try {
        var SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
        var SQLiteStatement = Java.use('android.database.sqlite.SQLiteStatement');
        //var SQLiteQuery = Java.use('android.database.sqlite.SQLiteQuery');
        SQLiteDatabase.rawQuery.overload('java.lang.String', '[Ljava.lang.String;').implementation = function(sql, selectionArgs) {
            console.log("\n" + " ".repeat(80));
            console.log("sql: query (rawquery)");
            console.log(" ".repeat(80));
            console.log("sql: " + sql);
            if (selectionArgs) {
                console.log("sql: args: " + JSON.stringify(selectionArgs));
            }
            return this.rawQuery(sql, selectionArgs);
        };
        SQLiteDatabase.execSQL.overload('java.lang.String').implementation = function(sql) {
            console.log("\nsql: execsql: " + sql);
            return this.execSQL(sql);
        };
        SQLiteDatabase.execSQL.overload('java.lang.String', '[Ljava.lang.Object').implementation = function(sql, bindArgs) {
            console.log("\n" + " ".repeat(80));
            console.log("sql: execsql with params");
            console.log(" ".repeat(80));
            console.log("sql: " + sql);
            if (bindArgs && bindArgs.length > 0) {
                console.log("sql: params:");
                for (var i = 0; i < bindArgs.length; i++) {
                    console.log("  [" + i + "]: " + bindArgs[i]);
                }
            }
            return this.execSQL(sql, bindArgs);
        };
        SQLiteStatement.executeInsert.implementation = function() {
            console.log("\nsql: insert");
            var result = this.executeInsert();
            console.log("sql: insert id: " + result);
            return result;
        };
        SQLiteStatement.executeUpdateDelete.implementation = function() {
            console.log("\nsql: update/delete");
            var result = this.executeUpdateDelete();
            console.log("sql: rows affected: " + result);
            return result;
        };
        console.log("database: ok");
    } catch (e) {
        console.log("database: error: " + e);
    }
    */
    
    //sharedpreferences
    try {
        var SharedPreferences = Java.use('android.content.SharedPreferences');
        var Editor = Java.use('android.content.SharedPreferences$Editor');

        SharedPreferences.edit.implementation = function() {
            var editor = this.edit();
            console.log("\nediting prefs");
            return editor;
        };

        Editor.putString.overload('java.lang.String', 'java.lang.String').implementation = function(key, value) {
            console.log("\nputstring");
            console.log("key: " + key);
            console.log("value: " + value);
            return this.putString(key, value);
        };

        Editor.putInt.overload('java.lang.String', 'int').implementation = function(key, value) {
            console.log("\nputint");
            console.log("key: " + key);
            console.log("value: " + value);
            return this.putInt(key, value);
        };

        Editor.putBoolean.overload('java.lang.String', 'boolean').implementation = function(key, value) {
            console.log("\nputboolean");
            console.log("key: " + key);
            console.log("value: " + value);
            return this.putBoolean(key, value);
        };

        Editor.commit.implementation = function() {
            console.log("\ncommit");
            return this.commit();
        };

        Editor.apply.implementation = function() {
            console.log("\napply");
            this.apply();
        };

        console.log("sharedprefs: ok");
    } catch (e) {
        console.log("sharedprefs: error: " + e);
    }

    function printHexDump(bytes, offset, length) {
        if (!bytes || bytes.length === 0) {
            console.log("  (empty)");
            return;
        }
        var bytesArray;
        if (bytes instanceof ArrayBuffer || bytes instanceof Array) {
            bytesArray = new Uint8Array(bytes);
        } else if (typeof bytes === 'object' && bytes.handle) {
            try {
                bytesArray = Java.array('byte', bytes);
            } catch (e) {
                bytesArray = bytes;
            }
        } else {
            bytesArray = bytes;
        }
        var maxLen = Math.min(length, bytesArray.length);
        for (var i = 0; i < maxLen; i += 16) {
            var line = "  " + ("0000" + (offset + i).toString(16)).slice(-4) + ": ";
            for (var j = 0; j < 16; j++) {
                if (i + j < maxLen) {
                    var b = bytesArray[i + j];
                    if (typeof b === 'number') {
                        line += ("0" + (b & 0xFF).toString(16)).slice(-2) + " ";
                    } else {
                        line += ("0" + (b.charCodeAt(0) & 0xFF).toString(16)).slice(-2) + " ";
                    }
                } else {
                    line += "   ";
                }
                if (j === 7) line += " ";
            }
            line += " |";
            for (var j = 0; j < 16 && i + j < maxLen; j++) {
                var b = bytesArray[i + j];
                var charCode;
                if (typeof b === 'number') {
                    charCode = b & 0xFF;
                } else {
                    charCode = b.charCodeAt(0) & 0xFF;
                }
                if (charCode >= 32 && charCode <= 126) {
                    line += String.fromCharCode(charCode);
                } else {
                    line += ".";
                }
            }
            line += "|";
            console.log(line);
        }
        if (bytesArray.length > maxLen) {
            console.log("  ... and " + (bytesArray.length - maxLen) + " more bytes");
        }
    }
    
    function bytesToHex(bytes) {
        if (!bytes) return "null";
        var hex = [];
        for (var i = 0; i < bytes.length; i++) {
            var b = bytes[i] & 0xFF;
            hex.push(('0' + b.toString(16)).slice(-2));
        }
        return hex.join('');
    }
    
    //past3d
    function base64Encode(bytes) {
        if (!bytes || bytes.length === 0) return "";
        var bytesArray;
        if (bytes instanceof ArrayBuffer || bytes instanceof Array) {
            bytesArray = new Uint8Array(bytes);
        } else {
            bytesArray = bytes;
        }
        var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
        var result = '';
        var i = 0;
        var len = bytesArray.length;
        while (i < len) {
            var b1 = bytesArray[i++] & 0xFF;
            if (i == len) {
                result += chars.charAt(b1 >> 2);
                result += chars.charAt(((b1 & 0x03) << 4));
                result += '==';
                break;
            }
            var b2 = bytesArray[i++] & 0xFF;
            if (i == len) {
                result += chars.charAt(b1 >> 2);
                result += chars.charAt(((b1 & 0x03) << 4) | (b2 >> 4));
                result += chars.charAt(((b2 & 0x0F) << 2));
                result += '=';
                break;
            }
            var b3 = bytesArray[i++] & 0xFF;
            result += chars.charAt(b1 >> 2);
            result += chars.charAt(((b1 & 0x03) << 4) | (b2 >> 4));
            result += chars.charAt(((b2 & 0x0F) << 2) | (b3 >> 6));
            result += chars.charAt(b3 & 0x3F);
        }
        return result;
    }
});

setImmediate(function() {
    try {
        Java.perform(function() {
            var TrustManagerFactory = Java.use('javax.net.ssl.TrustManagerFactory');
            TrustManagerFactory.init.overload('java.security.KeyStore').implementation = function(ks) {
                console.log("trustmanagerfactory.init intercepted");
                return this.init(null);
            };
            var SSLParameters = Java.use('javax.net.ssl.SSLParameters');
            SSLParameters.setEndpointIdentificationAlgorithm.implementation = function(algorithm) {
                console.log("disabling endpoint identification: " + algorithm);
                return this.setEndpointIdentificationAlgorithm(null);
            };
            var SSLCertificateSocketFactory = Java.use('android.net.SSLCertificateSocketFactory');
            SSLCertificateSocketFactory.getDefaultHttpsSocketFactory.implementation = function() {
                console.log("sslcertificatesocketfactory.getdefaulthttpssocketfactory captured");
                return SSLCertificateSocketFactory.getDefault(10000);
            };
        });
    } catch (e) {
        console.log("error: " + e);
    }
});
