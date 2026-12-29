"""Client fingerprints, session layouts and validated build profiles."""
from dataclasses import dataclass


@dataclass(frozen=True)
class SessionLayout:
    root_rva: int
    vtable_rva: int
    session_offset: int = 0x48
    slots_offset: int = 0x231
    slot_stride: int = 0x148
    slot_count: int = 4


DEFAULT_LAYOUT=SessionLayout(0x4a50750,0x40f8d00)


@dataclass(frozen=True)
class HandshakeOpcodes:
    auth_session: int = 0x440001
    auth_continued: int = 0x440003
    challenge: int = 0x4c0000
    enable: int = 0x4c0004
    ack: int = 0x440005
    # Optional empty client frame sent between the login message and the ack.
    after_auth: int | None = None

    @property
    def connect_to(self):
        """Server order to open another game connection (same group as the challenge)."""
        return self.challenge & 0xffff0000 | 8


@dataclass(frozen=True)
class BuildProfile:
    build: int
    version: str
    image_sha256: str | None
    compressed_opcode: int
    bundle_opcode: int
    evidence: str
    live_verified: bool = False
    key_locator_verified: bool = False
    control_opcodes_verified: bool = False
    layout: SessionLayout | None = None
    handshake: HandshakeOpcodes = HandshakeOpcodes()


# 69875 control opcodes: static analysis only.
# 70575: complete continued-session capture validated on 2026-10-24.
# 70688: session layout, control opcodes and a complete authenticated connection
# validated locally on 2026-10-31. The 70575 profile remains independent.
# 70783: session layout, control opcodes and three complete authenticated
# connections validated locally on 2026-11-04.
# 70961: session layout, control opcodes and four complete authenticated
# connections validated locally on 2026-11-20.
# Forever 71037: handshake, session layout and four complete authenticated
# connections validated locally on 2026-11-24.
PROFILES = {
    69875: BuildProfile(69875, '12.1.0.69875', None, 0x4c000e, 0x4c000d,
                        'reference_static_69875'),
    70575: BuildProfile(70575, '12.1.5.70575',
                        '14b70997cf6c7971a4fcd533b7f421316b6a3da0c8da3710425a8dd20e356a29',
                        0x4c000e, 0x4c000d, 'live_70575_continued_session_20261024',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=DEFAULT_LAYOUT),
    70688: BuildProfile(70688, '12.1.5.70688',
                        '5cc7dd578e4100f43b630eff8f8ae6fa32907cda83451c434ae01046052d1d4f',
                        0x4c000e, 0x4c000d, 'live_70688_continued_session_20261031',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4ae07d0,0x4187e88)),
    70783: BuildProfile(70783, '12.1.5.70783',
                        '01622a961b5ef41f7a8da63f3683a49b41ea27bb0f1ff8e737fc520fe75873dc',
                        0x4c000e, 0x4c000d, 'live_70783_authenticated_sessions_20261104',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4a51818,0x40f9ac8)),
    70961: BuildProfile(70961, '12.1.5.70961',
                        '75eaa7d66a4b02019d120cd9de4f6ed441a137a3289d49db95610c0349b4a11c',
                        0x4c000e, 0x4c000d, 'live_70961_authenticated_sessions_20261120',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4a47768,0x40eecb8)),
    71037: BuildProfile(71037, '1.60.1.71037',
                        '05ab223083d4fd5ff48c2d359cff512afc31e7b1bf6b3eb6f1559b2d69c9e386',
                        0x4e000e, 0x4e000d, 'live_71037_authenticated_sessions_20261124',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4bfe828,0x4276ac0),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71091: BuildProfile(71091, '1.60.1.71091',
                        '6d523746a0d4ba357135645d3c718beebfd613be9ada10f7a1dc49033ffedbee',
                        0x4e000e, 0x4e000d, 'live_71091_authenticated_sessions_20261125',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4a6d9f8,0x40e4b00),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71139: BuildProfile(71139, '1.60.1.71139',
                        '54ff657c1d27d05f0fc55cb426c9ade06041504e62fc5d2985f83aecacf4b046',
                        0x4e000e, 0x4e000d, 'live_71139_authenticated_sessions_20261126',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4b74a38,0x41eb8f8),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71240: BuildProfile(71240, '12.1.7.71240',
                        '706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132',
                        0x4e000e, 0x4e000d, 'live_71240_authenticated_sessions_20261202',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4b6dbe8,0x415d498),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71263: BuildProfile(71263, '12.1.7.71263',
                        'a665ec5a60de15d1f863c57adbcb12d6a3a933e8d00ef96f0299f15617bb4b72',
                        0x4e000e, 0x4e000d, 'live_71263_authenticated_sessions_20261203',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4b6dbd8,0x415d3d8),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71346: BuildProfile(71346, '1.60.1.71346',
                        '02466be11632f96615bd09d4c22a9ee6c2ed890932c2dbea99000b2973b0e4a0',
                        0x4e000e, 0x4e000d, 'live_71346_authenticated_sessions_20261210',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4b6e988,0x41e79c8),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71401: BuildProfile(71401, '12.1.7.71401',
                        '203c8bf0e720781a63745c5ed872e132c541252b7c317eb223ed262dfce042f3',
                        0x4e000e, 0x4e000d, 'live_71401_authenticated_sessions_20261210',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4c6fba8,0x4261f90),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71423: BuildProfile(71423, '12.1.7.71423',
                        'f953ff49158bb223729e92fa716c1a8eede72e1f50e24e4a4b1ca53d60c393e5',
                        0x4e000e, 0x4e000d, 'live_71423_authenticated_sessions_20261212',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4d0abf8,0x42fa6e8),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71427: BuildProfile(71427, '1.60.1.71427',
                        '29f3c0aacbafc8e7d80d22776c59b21b46fb843cf17f84d7f563c613ad70e351',
                        0x4e000e, 0x4e000d, 'live_71427_authenticated_sessions_20261217',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4b749e8,0x41ebb08),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71535: BuildProfile(71535, '12.1.7.71535',
                        'b9a0c807d169bd242c161ffeb25b8a12e8fce93dd853c1b3ee5b0edd1df74233',
                        0x4e000e, 0x4e000d, 'live_71535_authenticated_sessions_20261218',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4c70c48,0x42631e8),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71542: BuildProfile(71542, '1.60.1.71542',
                        '65d972641a7705338dd034834d046c73e25d0b38113472ad6cac7e03feaed130',
                        0x4e000e, 0x4e000d, 'live_71542_authenticated_sessions_20261218',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4c07968,0x427daa8),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71586: BuildProfile(71586, '12.1.7.71586',
                        'bc1ef98e479433d2013876305592b8b15c4305b7e62d24ff8895346d6523c77c',
                        0x4e000e, 0x4e000d, 'live_71586_authenticated_sessions_20261219',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4c6db48,0x425ccd8),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005)),
    71619: BuildProfile(71619, '1.60.1.71619',
                        '5cda28855d7bed2f5668f3b40e2c201aa4a725b764b2f3f16189a2316c9fcb59',
                        0x4e000e, 0x4e000d, 'live_71619_authenticated_sessions_20261223',
                        live_verified=True, key_locator_verified=True, control_opcodes_verified=True,
                        layout=SessionLayout(0x4b6ead8,0x41e7718),
                        handshake=HandshakeOpcodes(auth_session=0x460001, auth_continued=0x460003,
                            challenge=0x4e0000, enable=0x4e0004, ack=0x460005, after_auth=0x460009)),
}


def active_profiles():
    from .updates import installed,default_store
    from .trust import PUBLIC_KEY
    profiles=dict(PROFILES)
    for value in installed(default_store(),PUBLIC_KEY):
        layout=SessionLayout(**{k:value[k] for k in ('root_rva','vtable_rva','session_offset','slots_offset','slot_stride','slot_count')})
        profiles[value['build']]=BuildProfile(value['build'],value['version'],value['image_sha256'],
            value['compressed_opcode'],value['bundle_opcode'],'signed_continued_session_profile',True,True,True,layout)
    return profiles


def select_profile(build, *, experimental=False, image_sha256=None):
    profiles=active_profiles()
    if type(build) is not int or build not in profiles:
        raise ValueError('unsupported_build')
    if type(experimental) is not bool:
        raise ValueError('invalid_experimental_flag')
    profile=profiles[build]
    if not profile.live_verified and not experimental:
        raise ValueError('build_requires_validation')
    if image_sha256 is not None and image_sha256 != profile.image_sha256:
        raise ValueError('client_fingerprint_mismatch')
    return profile


def is_forever(build):
    profile = active_profiles().get(build)
    return profile is not None and profile.version.startswith('1.60.')
