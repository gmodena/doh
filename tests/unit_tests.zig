const std = @import("std");
const testing = std.testing;
const server = @import("server");
const prom = @import("metrics");

const test_cert_path = "/tmp/test_cert.pem";
const test_key_path = "/tmp/test_key.pem";

// Throwaway self-signed cert/key for testing only (CN=localhost, RSA-2048).
// Must be a loadable pair: tests that exercise init steps *after* the SSL
// context setup depend on wolfSSL accepting these.
const test_cert_content =
    \\-----BEGIN CERTIFICATE-----
    \\MIIDCzCCAfOgAwIBAgIUcV2pyqXV6G/qHT7RlJ2RD8gM3tswDQYJKoZIhvcNAQEL
    \\BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIwNTIyMDM0M1oYDzIxMjYx
    \\MTExMjIwMzQzWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB
    \\AQUAA4IBDwAwggEKAoIBAQDPU4f8rg5rNH3FZqKhWRbOE8KcLJ0gOgM5SO4uWTND
    \\KUbE1OjCueAB5TGm487cJirtoMgDbeS4YnW89trBl94vsUx1ChQ3OJyWxW3ITudi
    \\FKwZPuuuCeSzBRpFBEfeoI7F/9RgLibVczTKFeKrszaTbrw02ObtayqcqGTSuC5o
    \\SwRXmXa8vc0b7smOdpzfXhYrZF4P4my+P25XqJ7kHwflrsPvd5D0w13jJpVmgAqK
    \\V2y2xPtH5KCkWDJBkDRrxSCiMSuPKnVqqCRooRCCWES1E4WvDJlRYYsClaA2Q2vr
    \\7QS8bTdJ9OJVvk2ASFakX26C1Nl68uv6Hs4m/e0723wRAgMBAAGjUzBRMB0GA1Ud
    \\DgQWBBSFDrauCoowvFCj1x3C/oTHhuyEITAfBgNVHSMEGDAWgBSFDrauCoowvFCj
    \\1x3C/oTHhuyEITAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQB+
    \\2cU6aaFIG8fVWjJ5o3tuMcfGGaxoP/9SEKTqrR0U4+NOFG5sJ7ry1JpbMw9Vyw8r
    \\Gey7srhBPC6S8gZFoa4Yda9YANzpsdS118nBXWnYQr2vedgzJf59V/1Hh8P+GgbR
    \\8CsvGKtNM/c3X0LMf5I6Gr4PEN4y6Vs39rt1UrRjhSz9I55yahBfK6qZ7W7DFjkk
    \\jBh8DVxpAtRPZMhNw0oIGfetXlTvLBY8GDsiySOL+G42NfowU5y3GWwYY1wlKc0y
    \\jJQYAG64DUwcoNflwICYPrySnHlHc0zqrcT0xr3mxAqt/9Pde6DiYMnFs/sMWVYB
    \\9ZCkpkqKrn0DieVuujJt
    \\-----END CERTIFICATE-----
    \\
;

const test_key_content =
    \\-----BEGIN PRIVATE KEY-----
    \\MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDPU4f8rg5rNH3F
    \\ZqKhWRbOE8KcLJ0gOgM5SO4uWTNDKUbE1OjCueAB5TGm487cJirtoMgDbeS4YnW8
    \\9trBl94vsUx1ChQ3OJyWxW3ITudiFKwZPuuuCeSzBRpFBEfeoI7F/9RgLibVczTK
    \\FeKrszaTbrw02ObtayqcqGTSuC5oSwRXmXa8vc0b7smOdpzfXhYrZF4P4my+P25X
    \\qJ7kHwflrsPvd5D0w13jJpVmgAqKV2y2xPtH5KCkWDJBkDRrxSCiMSuPKnVqqCRo
    \\oRCCWES1E4WvDJlRYYsClaA2Q2vr7QS8bTdJ9OJVvk2ASFakX26C1Nl68uv6Hs4m
    \\/e0723wRAgMBAAECggEAQDOfRE2IFIWkPulKCkniyH0RAjjEjXK5hddCPqMLv0v8
    \\aL5/t7FEn4GgbwxThhPhrkVgOsOglMKUsCgHVPTY7o7qXMH6waDryLqphOJ+P36k
    \\TosQA4x3wEIfwOiS8utoWwMeeoxAJVAwNDYzw7TS/TPI31qdpD7P6sQwuJolcNDf
    \\VFbZOREsjLTJfjo6QHlpnpp0Y6icfvy4LDYj1eeYHUoNzO1I4AwQfLbrm8ghJ/JP
    \\/xJ59WTRhOU8PCS9KQ1cBI8/A6wE2RnhglCUkLMzSneVnti/gtepy2LQWhflrrV+
    \\LlKaL7uKIaOH9eGf/ELUKV1i7n2Ik7BhU9zbvf97kwKBgQDx4w2/A2M42ujvsmL2
    \\skuVDm7w+XESafDgtK4Lq9w8WZbEDrJkOus6o+owCQsfrgWPKlQPlWi7yHjmxKag
    \\Cu82CNM0Dy7y24OG/heY8/S1A6Q09T0SYo0Iqb5SJxtJ5nNTMqwE+48saxjjCRyi
    \\g46v3RJLyt7BG+dZ5bw+zeRjQwKBgQDbbEMkCZNSp7LaXtB9uDfSi1OA2k+E+7H+
    \\6D785sR08HG/smlok4+PpoDxrVvUFaoiZ6u/M7njSSPYbBd1ypSmPLZHPFTwQewG
    \\perel5tI7muGDa865jzTy/Ha3FZMLuX7YmAuHtHd8HprP6q7GVgDwJPISfRHG8mO
    \\+0BcolysGwKBgEEElx1Q+8q8jQBhItjM9CQMzSVY51vbvjOoXWAlwf0215+7k5f9
    \\fl000i43QBYz4Kqq5g2KS6yuJlFhaqh6R/JuTNchfa0p9CDFC/LBIHXHlMvnX5Mh
    \\imdZuR68BEnI+BbU+Age1k1KPFZKjLfiROhgtBpLXbTqmzU+22rGTS2hAoGAK7j3
    \\6/9odsjpz6+i9do2bWLL4doejE4nGrcmjfhh3zdmQx+G94qnyaUQ/pdfu/QRMcfc
    \\pj3lZY/Wb7KiPht+4V0pqSoxdqp8IJsBIReunqq7jDu/1gm4xy9VYxoSrB2QQDZL
    \\GgWUJhhcHHDUUXHsYtsF15w868pysGYKXisQMk8CgYEAl6RDXQdwZanDYWxD4Kc4
    \\cotorUJzkRBmndT5/SJDTP1eXJMlwU7/p6gHHFM8fT3w48OuNvN7bNhXKWTZpMiL
    \\MaWEo+ech8R5cjhkeQUA3jQuSg/RiZBOnqXfbhvYIcXk4gI/Xbql8Xi7esTKEBci
    \\zhoTfZxVOQ6KSIQOcn/DGpA=
    \\-----END PRIVATE KEY-----
    \\
;

fn createTestCerts(io: std.Io) !void {
    const cwd = std.Io.Dir.cwd();
    try cwd.writeFile(io, .{ .sub_path = test_cert_path, .data = test_cert_content });
    try cwd.writeFile(io, .{ .sub_path = test_key_path, .data = test_key_content });
}

fn cleanupTestCerts(io: std.Io) void {
    const cwd = std.Io.Dir.cwd();
    cwd.deleteFile(io, test_cert_path) catch {};
    cwd.deleteFile(io, test_key_path) catch {};
}

// A Config backed entirely by string literals: nothing to free, and the paths
// stay NUL-terminated for the wolfSSL calls in Server.init that take `.ptr`.
fn testConfig() server.Config {
    return .{
        .server = .{
            .listen_address = "127.0.0.1",
            .listen_port = 8443,
            .metrics_port = 8192,
            .max_concurrent_connections = 100,
            .connection_timeout_ms = 30000,
            .max_retry_attempts = 3,
            .retry_delay_ms = 100,
        },
        .dns = .{
            .server = "8.8.8.8",
            .port = 53,
            .pool_size = 10,
            .response_size = 4096,
            .socket_timeout_ms = 5000,
        },
        .ssl = .{
            .cert_file = test_cert_path,
            .key_file = test_key_path,
            .handshake_timeout_ms = 5000,
            .handshake_max_attempts = 5,
        },
        .http = .{
            .buffer_size = 1460,
            .cache_control_max_age = 300,
            .max_concurrent_streams = 100,
            .initial_window_size = 65536,
        },
    };
}

// Unit Tests

test "decodeUrlSafeBase64: valid input" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    // "hello" encoded as URL-safe base64
    const encoded = "aGVsbG8";
    const decoded = try server.decodeUrlSafeBase64(allocator, encoded);

    try testing.expectEqualSlices(u8, "hello", decoded);
}

test "decodeUrlSafeBase64: input with padding needed" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    // Test data that needs padding
    const encoded = "aGVsbA"; // "hell"
    const decoded = try server.decodeUrlSafeBase64(allocator, encoded);

    try testing.expectEqualSlices(u8, "hell", decoded);
}

test "decodeUrlSafeBase64: empty input" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const encoded = "";
    const decoded = try server.decodeUrlSafeBase64(allocator, encoded);

    try testing.expectEqual(@as(usize, 0), decoded.len);
}

test "Config: default values" {
    const config = try server.Config.defaults(testing.allocator);
    defer config.deinit(testing.allocator);

    try testing.expectEqual(@as(u16, 8443), config.server.listen_port);
    try testing.expectEqualSlices(u8, "8.8.8.8", config.dns.server);
    try testing.expectEqual(@as(u16, 53), config.dns.port);
}

test "Config - custom values" {
    const config = try server.Config.defaults(testing.allocator);
    defer config.deinit(testing.allocator);

    try testing.expectEqual(@as(u16, 8443), config.server.listen_port);
    try testing.expectEqualSlices(u8, "8.8.8.8", config.dns.server);
    try testing.expectEqual(@as(u16, 53), config.dns.port);
    try testing.expectEqualSlices(u8, "./certs/server.crt", config.ssl.cert_file);
    try testing.expectEqualSlices(u8, "./certs/server.key", config.ssl.key_file);
}

const MockFrame = extern struct {
    hd: MockFrameHd,
    headers: MockHeaders,
};

const MockFrameHd = extern struct {
    length: u32,
    stream_id: i32,
    type: u8,
    flags: u8,
    reserved: u8,
};

const MockHeaders = extern struct {
    cat: u32,
};

const MockClientData = struct {
    session: ?*anyopaque = null,
    ssl: ?*anyopaque = null,
    has_frame: bool = false,
    has_header: bool = false,
    method: u8 = 0,
    name: [*c]const u8 = null,
    value: [*c]const u8 = null,
    request_path: []const u8 = "",
    dns_request: []const u8 = "",
    stream_id: i32 = 1,
};

test "onFrameRecv callback: client data structure" {
    const client_data = MockClientData{};
    try testing.expect(!client_data.has_frame);
    try testing.expect(!client_data.has_header);
    try testing.expect(client_data.stream_id == 1);
}

test "Server init: invalid certificate path" {
    var config = try server.Config.defaults(testing.allocator);
    defer config.deinit(testing.allocator);

    // Update to invalid paths for this test
    testing.allocator.free(config.ssl.cert_file);
    testing.allocator.free(config.ssl.key_file);
    config.ssl.cert_file = try testing.allocator.dupe(u8, "/nonexistent/cert.pem");
    config.ssl.key_file = try testing.allocator.dupe(u8, "/nonexistent/key.pem");

    var metrics = prom.Metrics.init();
    const result = server.Server.init(std.testing.io, testing.allocator, config, &metrics);
    try testing.expectError(error.CertLoadFailed, result);
}

// Regression: Server.init must release everything it acquired when a *later*
// init step fails. listen() is the last step, so a failure there used to leak
// the DNS connection pool. In main() that tripped the DebugAllocator leak
// check, which aborted with "panic: leak" and hid the real error.
// testing.allocator fails this test if the pool is leaked again.
test "Server init: releases resources when listen fails" {
    const io = std.testing.io;

    try createTestCerts(io);
    defer cleanupTestCerts(io);

    // Hold an ephemeral port so Server.init's listen() is guaranteed to fail.
    // Server.init listens without reuse_address, so the collision is reliable.
    var squatted_addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var squatter = try squatted_addr.listen(io, .{});
    defer squatter.deinit(io);

    var sockaddr: std.posix.sockaddr.in = undefined;
    var sockaddr_len: std.posix.socklen_t = @sizeOf(@TypeOf(sockaddr));
    const rc = std.posix.system.getsockname(squatter.socket.handle, @ptrCast(&sockaddr), &sockaddr_len);
    try testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(rc));

    var config = testConfig();
    config.server.listen_port = std.mem.bigToNative(u16, sockaddr.port);

    var metrics = prom.Metrics.init();
    const result = server.Server.init(io, testing.allocator, config, &metrics);
    try testing.expectError(error.AddressInUse, result);
}

test "decodeUrlSafeBase64: URL-safe characters" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    // Test with URL-safe base64 characters (- and _)
    const encoded = "PD8-Pz8_"; // Contains URL-safe chars
    const decoded = try server.decodeUrlSafeBase64(allocator, encoded);

    // Should decode without error
    try testing.expect(decoded.len > 0);
}

test "decodeUrlSafeBase64: misc padding scenarios" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const test_cases = [_]struct {
        input: []const u8,
        expected_len: usize,
    }{
        .{ .input = "YQ", .expected_len = 1 }, // "a" with 2 pad chars needed
        .{ .input = "YWI", .expected_len = 2 }, // "ab" with 1 pad char needed
        .{ .input = "YWJj", .expected_len = 3 }, // "abc" with no pad chars needed
    };

    for (test_cases) |case| {
        const decoded = try server.decodeUrlSafeBase64(allocator, case.input);
        try testing.expect(decoded.len == case.expected_len);
    }
}

test "decodeUrlSafeBase64: memory cleanup" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const encoded = "dGVzdA"; // "test"
    const decoded = try server.decodeUrlSafeBase64(allocator, encoded);

    try testing.expectEqualSlices(u8, "test", decoded);
}

test "decodeUrlSafeBase64: invalid base64 characters" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const invalid_encoded = "@@@@";
    const result = server.decodeUrlSafeBase64(allocator, invalid_encoded);

    try testing.expectError(error.InvalidCharacter, result);
}
