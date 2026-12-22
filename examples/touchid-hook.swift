import Foundation
import LocalAuthentication

// Reference macOS Touch ID hook for `skidact-gate approve --auth-hook`.
// Compile locally: `swiftc -O examples/touchid-hook.swift -o ~/.local/bin/skidact-touchid-hook`
let stdinData = FileHandle.standardInput.readDataToEndOfFile()
guard let json = try? JSONSerialization.jsonObject(with: stdinData) as? [String: Any],
      let tool = json["tool_name"] as? String,
      let aid = json["approval_id"] as? String else {
    fputs("invalid hook json\n", stderr)
    exit(2)
}

let ctx = LAContext()
var err: NSError?
guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
    fputs("Touch ID unavailable: \(err?.localizedDescription ?? "unknown")\n", stderr)
    exit(1)
}

let sem = DispatchSemaphore(value: 0)
var ok = false
ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Approve skidact \(tool) (\(aid))") { success, _ in
    ok = success
    sem.signal()
}
sem.wait()
exit(ok ? 0 : 1)
