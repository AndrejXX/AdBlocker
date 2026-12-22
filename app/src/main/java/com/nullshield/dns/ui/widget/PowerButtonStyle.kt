package com.nullshield.dns.ui.widget

enum class PowerButtonStyle(
    val id: String,
    val displayName: String,
    val subtitle: String
) {
    TITAN_CORE(
        id = "titan_core",
        displayName = "1. Titan Core Armor",
        subtitle = "Heavy multi-layer armored rings, 60-tick dial & sweeping radar core"
    ),
    CYBER_RADAR(
        id = "cyber_radar",
        displayName = "2. Cyber Radar HUD",
        subtitle = "Segmented outer arcs, 36 radar ticks & sweeping sonar beam"
    ),
    PLASMA_PULSE(
        id = "plasma_pulse",
        displayName = "3. Plasma Pulse",
        subtitle = "Concentric expanding energy shockwaves from glowing core"
    ),
    ORBITAL_SATELLITES(
        id = "orbital_satellites",
        displayName = "4. Orbital Satellites",
        subtitle = "Dual counter-orbiting satellite nodes with luminous trails"
    ),
    HEX_REACTOR(
        id = "hex_reactor",
        displayName = "5. Hex Reactor",
        subtitle = "Counter-rotating hexagonal energy frames & pulsing vertices"
    ),
    SONIC_EQUALIZER(
        id = "sonic_equalizer",
        displayName = "6. Sonic Equalizer",
        subtitle = "32 radial spectrum bars oscillating in smooth harmonic waves"
    ),
    QUANTUM_ATOM(
        id = "quantum_atom",
        displayName = "7. Quantum Atom",
        subtitle = "Three tilted elliptical electron orbits spinning at high speed"
    ),
    MATRIX_DOTS(
        id = "matrix_dots",
        displayName = "8. Dot Matrix Wave",
        subtitle = "Dual dotted perimeter rings with sweeping luminance wave"
    ),
    VORTEX_SPIRAL(
        id = "vortex_spiral",
        displayName = "9. Vortex Spiral",
        subtitle = "Multi-arm swirling energy arcs spiraling around the core"
    ),
    GYRO_GIMBAL(
        id = "gyro_gimbal",
        displayName = "10. Gyroscope Gimbal",
        subtitle = "Three nested gimbal rings rotating in alternating directions"
    ),
    SONAR_PING(
        id = "sonar_ping",
        displayName = "11. Deep Sonar Ping",
        subtitle = "Tactical crosshair grid, rotating beam & rhythmic ping echoes"
    ),
    NEON_COMET(
        id = "neon_comet",
        displayName = "12. Twin Neon Comets",
        subtitle = "Opposing high-speed glowing comet arcs chasing dual tracks"
    ),
    CARBON_TACHOMETER(
        id = "carbon_tachometer",
        displayName = "13. Carbon Tachometer",
        subtitle = "Metallic bezel with 28-segment animated rev-counter gauge"
    ),
    BIOLUMINESCENT(
        id = "bioluminescent",
        displayName = "14. Bioluminescent Halo",
        subtitle = "Breathing organic multi-layer aura with drifting bio-spores"
    ),
    CIRCUIT_PCB(
        id = "circuit_pcb",
        displayName = "15. Circuit Trace",
        subtitle = "Radial PCB traces, contact pads & traveling signal pulses"
    ),
    PRISM_AURORA(
        id = "prism_aurora",
        displayName = "16. Prism Aurora",
        subtitle = "Rotating luminous gradient halo with smoked glass rim"
    ),
    SHIELD_BASTION(
        id = "shield_bastion",
        displayName = "17. Fortress Bastion",
        subtitle = "Breathing octagonal armor plates with locking chevrons"
    ),
    HARMONIC_WAVE(
        id = "harmonic_wave",
        displayName = "18. Harmonic Wave",
        subtitle = "Continuous undulating sine-wave energy ribbon around core"
    ),
    CHRONO_GEAR(
        id = "chrono_gear",
        displayName = "19. Chrono Gear",
        subtitle = "Precision clockwork gear ring with counter-rotating inner dial"
    ),
    TERMINAL_DASH(
        id = "terminal_dash",
        displayName = "20. Terminal Dash",
        subtitle = "Double marching-ants dashed rings with console bracket markers"
    ),
    STARBURST_NOVA(
        id = "starburst_nova",
        displayName = "21. Starburst Nova",
        subtitle = "16 rotating alternating star rays with pulsing core corona"
    );

    companion object {
        const val DEFAULT_ID = "titan_core"

        fun byId(id: String?): PowerButtonStyle {
            if (id.isNullOrBlank()) return TITAN_CORE
            return entries.firstOrNull { it.id == id } ?: TITAN_CORE
        }
    }
}

enum class PowerButtonSpeed(
    val id: String,
    val label: String,
    val durationMs: Long
) {
    SLOW("slow", "Slow", 6000L),
    NORMAL("normal", "Normal", 3600L),
    FAST("fast", "Fast", 1800L);

    companion object {
        fun byId(id: String?): PowerButtonSpeed {
            return entries.firstOrNull { it.id == id } ?: NORMAL
        }
    }
}

enum class PowerButtonIcon(
    val id: String,
    val label: String
) {
    POWER("power", "Power"),
    SHIELD("shield", "Shield"),
    LOCK("lock", "Lock"),
    BOLT("bolt", "Bolt"),
    NET("net", "Net");

    companion object {
        fun byId(id: String?): PowerButtonIcon {
            return entries.firstOrNull { it.id == id } ?: POWER
        }
    }
}
