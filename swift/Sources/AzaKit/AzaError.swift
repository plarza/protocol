// UniFFI exports the Rust error's Display as `description` but doesn't declare the conformance, and
// without it `localizedDescription` (String(reflecting:)) is the enum dumped as Swift.
extension AzaError: CustomStringConvertible {}
