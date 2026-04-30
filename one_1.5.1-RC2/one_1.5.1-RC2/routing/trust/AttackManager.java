package routing.trust;

/**
 * Decides whether a node performs a malicious action under a configured
 * attack type and generates manipulated event reports when applicable.
 */
public class AttackManager {
	/** Default threshold for environment-aware attacks. */
	public static final double DEFAULT_TAU_ENV = 0.50;
	/** Default full period for the ON/OFF attack. */
	public static final double DEFAULT_ON_OFF_PERIOD = 100.0;
	/** Default malicious fraction within one ON/OFF period. */
	public static final double DEFAULT_ON_OFF_MALICIOUS_RATIO = 0.50;

	private final double tauEnv;
	private final double onOffPeriod;
	private final double onOffMaliciousRatio;

	/**
	 * Creates an attack manager with default thresholds.
	 */
	public AttackManager() {
		this(DEFAULT_TAU_ENV, DEFAULT_ON_OFF_PERIOD,
				DEFAULT_ON_OFF_MALICIOUS_RATIO);
	}

	/**
	 * Creates an attack manager with explicit thresholds.
	 *
	 * @param tauEnv outage threshold for environment-aware attacks
	 * @param onOffPeriod full switching period for ON/OFF attacks
	 * @param onOffMaliciousRatio malicious fraction of one ON/OFF period
	 */
	public AttackManager(double tauEnv, double onOffPeriod,
			double onOffMaliciousRatio) {
		this.tauEnv = clamp01(tauEnv);
		this.onOffPeriod = onOffPeriod > 0.0 ? onOffPeriod :
				DEFAULT_ON_OFF_PERIOD;
		this.onOffMaliciousRatio = clamp01(onOffMaliciousRatio);
	}

	/**
	 * Returns whether the node should act maliciously under the given attack
	 * type at the current time and context.
	 *
	 * @param nodeId node identifier
	 * @param attackType attack type
	 * @param time current simulation time
	 * @param pint current outage probability
	 * @param currentRegion node's current region
	 * @param originalRegion node's original region
	 * @return true if the attack should trigger, false otherwise
	 */
	public boolean isMaliciousAction(int nodeId, AttackType attackType,
			double time, double pint, String currentRegion,
			String originalRegion) {
		AttackType type = attackType;

		if (type == null) {
			return false;
		}

		switch (type) {
		case BLACKHOLE:
			return true;
		case FALSE_INJECTION:
			return true;
		case ON_OFF:
			return isOnOffMalicious(nodeId, time);
		case ENVIRONMENT_AWARE:
			return clamp01(pint) >= this.tauEnv;
		case CROSS_DOMAIN:
			return isCrossDomainTriggered(currentRegion, originalRegion);
		default:
			return false;
		}
	}

	/**
	 * Generates an event report value for a node under the given attack type.
	 * Normal behavior returns {@code trueEventValue}. Report-oriented attacks
	 * return the flipped value when their malicious condition is active.
	 *
	 * @param nodeId node identifier
	 * @param trueEventValue true event value in {0,1}
	 * @param attackType attack type
	 * @param time current simulation time
	 * @param pint current outage probability
	 * @param currentRegion node's current region
	 * @param originalRegion node's original region
	 * @return generated event report in {0,1}
	 */
	public int generateEventReport(int nodeId, int trueEventValue,
			AttackType attackType, double time, double pint,
			String currentRegion, String originalRegion) {
		int normalValue = sanitizeBinary(trueEventValue);

		if (attackType == null) {
			return normalValue;
		}

		switch (attackType) {
		case FALSE_INJECTION:
			return flip(normalValue);
		case ENVIRONMENT_AWARE:
			return isMaliciousAction(nodeId, attackType, time, pint,
					currentRegion, originalRegion)
					? flip(normalValue) : normalValue;
		case ON_OFF:
			return isMaliciousAction(nodeId, attackType, time, pint,
					currentRegion, originalRegion)
					? flip(normalValue) : normalValue;
		case CROSS_DOMAIN:
			return isMaliciousAction(nodeId, attackType, time, pint,
					currentRegion, originalRegion)
					? flip(normalValue) : normalValue;
		case BLACKHOLE:
		default:
			return normalValue;
		}
	}

	/**
	 * Returns whether an ON/OFF attack is currently in the malicious state.
	 * Each node gets a deterministic phase offset so nodes with the same period
	 * do not switch in perfect lockstep.
	 *
	 * @param nodeId node identifier
	 * @param time current simulation time
	 * @return true if the current phase is malicious
	 */
	private boolean isOnOffMalicious(int nodeId, double time) {
		double offset = deterministicUnit(nodeId) * this.onOffPeriod;
		double position = positiveModulo(time + offset, this.onOffPeriod);
		double maliciousWindow = this.onOffPeriod * this.onOffMaliciousRatio;
		return position < maliciousWindow;
	}

	/**
	 * Returns whether the cross-domain attack should trigger.
	 * The attack becomes active after a node migrates from R1 to R2.
	 *
	 * @param currentRegion current region name
	 * @param originalRegion original region name
	 * @return true if the cross-domain condition is satisfied
	 */
	private boolean isCrossDomainTriggered(String currentRegion,
			String originalRegion) {
		return DisasterEnvironment.REGION_R1.equalsIgnoreCase(
				safeRegion(originalRegion)) &&
				DisasterEnvironment.REGION_R2.equalsIgnoreCase(
						safeRegion(currentRegion));
	}

	/**
	 * Maps a node identifier to a deterministic unit-interval offset.
	 *
	 * @param nodeId node identifier
	 * @return value in [0,1)
	 */
	private double deterministicUnit(int nodeId) {
		long mixed = mix(0x9E3779B97F4A7C15L ^ (long) nodeId * 1103515245L);
		long bits = (mixed >>> 11) & ((1L << 53) - 1);
		return bits / (double) (1L << 53);
	}

	/**
	 * Returns a safe binary value in {0,1}.
	 *
	 * @param value raw event value
	 * @return sanitized binary value
	 */
	private int sanitizeBinary(int value) {
		return value == 0 ? 0 : 1;
	}

	/**
	 * Flips a binary event value.
	 *
	 * @param value binary event value
	 * @return flipped binary value
	 */
	private int flip(int value) {
		return 1 - sanitizeBinary(value);
	}

	/**
	 * Returns a positive modulo result.
	 *
	 * @param value input value
	 * @param mod modulus
	 * @return value modulo mod in [0, mod)
	 */
	private double positiveModulo(double value, double mod) {
		double result = value % mod;
		return result < 0.0 ? result + mod : result;
	}

	/**
	 * Normalizes a probability-like value to [0,1].
	 *
	 * @param value raw value
	 * @return clamped value
	 */
	private double clamp01(double value) {
		if (Double.isNaN(value) || Double.isInfinite(value)) {
			return 0.0;
		}
		if (value < 0.0) {
			return 0.0;
		}
		if (value > 1.0) {
			return 1.0;
		}
		return value;
	}

	/**
	 * Returns a non-null region string.
	 *
	 * @param region region name
	 * @return safe region string
	 */
	private String safeRegion(String region) {
		return region == null ? "" : region.trim();
	}

	/**
	 * Mixes bits for deterministic pseudo-random behavior.
	 *
	 * @param value input bits
	 * @return mixed bits
	 */
	private static long mix(long value) {
		long z = value + 0x9E3779B97F4A7C15L;
		z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
		z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
		return z ^ (z >>> 31);
	}
}
