// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The admin side of the Tom Secrets Manager's local protocol (protocol.md
/// 6): the admin client with its mutual challenge and `claim`, the runtime
/// directory, starting the service with its admin-key handover, and where the
/// product keeps its data. Used by the manager app, `tsm` and the service
/// itself; a client that only reads secrets needs none of it.
library;

export 'src/admin/admin_auth.dart';
export 'src/admin/admin_risk.dart';
export 'src/admin/admin_client.dart';
export 'src/admin/byte_channel.dart';
export 'src/admin/admin_keyring.dart';
export 'src/admin/chunked.dart';
export 'src/admin/control_doctor.dart';
export 'src/admin/server_token_guide.dart';
export 'src/admin/browser_hosts.dart';
export 'src/admin/data_directory.dart';
export 'src/admin/device_settings_keys.dart';
export 'src/admin/injection_variables.dart';
export 'src/admin/distribution.dart';
export 'src/admin/enclave_policy.dart';
export 'src/admin/enclave_status.dart';
export 'src/admin/enroll_mode.dart';
export 'src/admin/grant_filter.dart';
export 'src/admin/image_check.dart';
export 'src/admin/integrations.dart';
export 'src/admin/remote_admin.dart';
export 'src/admin/keychain_names.dart';
export 'src/admin/invitation_mode.dart';
export 'src/admin/pairing_mode.dart';
export 'src/admin/identity_words.dart';
export 'src/admin/runtime.dart';
export 'src/admin/service_identity.dart';
export 'src/admin/service_trust.dart';
export 'src/admin/starter.dart';
export 'src/admin/system_install.dart';
export 'src/admin/user_install.dart';
export 'src/admin/unlock_bundle.dart';
export 'src/admin/usage_alerts.dart';
export 'src/admin/windows_acl.dart';
