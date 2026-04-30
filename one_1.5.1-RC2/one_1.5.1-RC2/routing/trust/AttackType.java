package routing.trust;

/**
 * Supported attack types in the UAV trust experiment.
 */
public enum AttackType {
	/** Drops messages after receiving them. */
	BLACKHOLE,
	/** Flips the event report value. */
	FALSE_INJECTION,
	/** Alternates between normal and malicious behavior periodically. */
	ON_OFF,
	/** Attacks only when the environment is sufficiently unstable. */
	ENVIRONMENT_AWARE,
	/** Attacks after migrating from region R1 to region R2. */
	CROSS_DOMAIN
}
