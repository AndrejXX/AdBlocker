package com.nullshield.dns.ui.widget

enum class PowerButtonStyle(
    val id: String,
    val displayName: String,
    val subtitle: String
) {
    CYBER_RADAR(
        id = "cyber_radar",
        displayName = "1. Cyber Radar HUD",
        subtitle = "Segmented outer arcs, 36 radar ticks & sweeping sonar beam"
    ),
    PLASMA_PULSE(
        id = "plasma_pulse",
        displayName = "2. Plasma Pulse",
        subtitle = "Concentric expanding energy shockwaves from glowing core"
    ),
    ORBITAL_SATELLITES(
        id = "orbital_satellites",
        displayName = "3. Orbital Satellites",
        subtitle = "Dual counter-orbiting satellite nodes with luminous trails"
    ),
    HEX_REACTOR(
        id = "hex_reactor",
        displayName = "4. Hex Reactor",
        subtitle = "Counter-rotating hexagonal energy frames & pulsing vertices"
    ),
    SONIC_EQUALIZER(
        id = "sonic_equalizer",
        displayName = "5. Sonic Equalizer",
        subtitle = "32 radial spectrum bars oscillating in smooth harmonic waves"
    ),
    QUANTUM_ATOM(
        id = "quantum_atom",
        displayName = "6. Quantum Atom",
        subtitle = "Three tilted elliptical electron orbits spinning at high speed"
    ),
    MATRIX_DOTS(
        id = "matrix_dots",
        displayName = "7. Dot Matrix Wave",
        subtitle = "Dual dotted perimeter rings with sweeping luminance wave"
    ),
    VORTEX_SPIRAL(
        id = "vortex_spiral",
        displayName = "8. Vortex Spiral",
        subtitle = "Multi-arm swirling energy arcs spiraling around the core"
    ),
    GYRO_GIMBAL(
        id = "gyro_gimbal",
        displayName = "9. Gyroscope Gimbal",
        subtitle = "Three nested gimbal rings rotating in alternating directions"
    ),
    SONAR_PING(
        id = "sonar_ping",
        displayName = "10. Deep Sonar Ping",
        subtitle = "Tactical crosshair grid, rotating beam & rhythmic ping echoes"
    ),
    NEON_COMET(
        id = "neon_comet",
        displayName = "11. Twin Neon Comets",
        subtitle = "Opposing high-speed glowing comet arcs chasing dual tracks"
    ),
    CARBON_TACHOMETER(
        id = "carbon_tachometer",
        displayName = "12. Carbon Tachometer",
        subtitle = "Metallic bezel with 28-segment animated rev-counter gauge"
    ),
    BIOLUMINESCENT(
        id = "bioluminescent",
        displayName = "13. Bioluminescent Halo",
        subtitle = "Breathing organic multi-layer aura with drifting bio-spores"
    ),
    CIRCUIT_PCB(
        id = "circuit_pcb",
        displayName = "14. Circuit Trace",
        subtitle = "Radial PCB traces, contact pads & traveling signal pulses"
    ),
    PRISM_AURORA(
        id = "prism_aurora",
        displayName = "15. Prism Aurora",
        subtitle = "Rotating prismatic gradient halo with smoked glass rim"
    ),
    SHIELD_BASTION(
        id = "shield_bastion",
        displayName = "16. Fortress Bastion",
        subtitle = "Breathing octagonal armor plates with locking chevrons"
    ),
    HARMONIC_WAVE(
        id = "harmonic_wave",
        displayName = "17. Harmonic Wave",
        subtitle = "Continuous undulating sine-wave energy ribbon around core"
    ),
    CHRONO_GEAR(
        id = "chrono_gear",
        displayName = "18. Chrono Gear",
        subtitle = "Precision clockwork gear ring with counter-rotating inner dial"
    ),
    TERMINAL_DASH(
        id = "terminal_dash",
        displayName = "19. Terminal Dash",
        subtitle = "Double marching-ants dashed rings with console bracket markers"
    ),
    STARBURST_NOVA(
        id = "starburst_nova",
        displayName = "20. Starburst Nova",
        subtitle = "16 rotating alternating star rays with pulsing core corona"
    );

    companion object {
        const val DEFAULT_ID = "cyber_radar"

        fun byId(id: String?): PowerButtonStyle {
            if (id.isNullOrBlank()) return CYBER_RADAR
            return entries.firstOrNull { it.id == id } ?: CYBER_RADAR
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
