package applications;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import core.Application;
import core.DTNHost;
import core.Message;
import core.Settings;
import core.SimClock;
import core.SimScenario;
import routing.TrustAwareUAVRouter;
import routing.trust.DisasterEnvironment;

/**
 * Minimal disaster event application for the UAV trust experiment.
 * <p>
 * Responsibilities:
 * <pre>
 * 1. periodically derive a region-specific event truth value
 * 2. ask TrustAwareUAVRouter to generate the node's possibly manipulated
 *    event report
 * 3. create event report messages addressed to the configured host range
 * </pre>
 * Incoming event messages are left untouched because the trust-aware router
 * already consumes the report metadata in its transfer hook.
 */
public class DisasterEventApplication extends Application {
	/** Application id. */
	public static final String APP_ID =
			"fi.tkk.netlab.DisasterEventApplication";

	/** Settings keys. */
	public static final String EVENT_INTERVAL_S = "interval";
	public static final String EVENT_OFFSET_S = "offset";
	public static final String EVENT_SIZE_S = "messageSize";
	public static final String EVENT_PREFIX_S = "eventPrefix";
	public static final String DEST_RANGE_S = "destinationRange";
	public static final String RNG_SEED_S = "seed";
	public static final String R1_TRUE_PROB_S = "r1TrueProbability";
	public static final String R2_TRUE_PROB_S = "r2TrueProbability";
	public static final String FANOUT_LIMIT_S = "fanoutLimit";

	/** Message property used for lightweight filtering in handle(). */
	public static final String EVENT_TYPE_PROP = "trust.eventType";
	public static final String EVENT_TYPE_VALUE = "disaster-report";

	private final double interval;
	private final double offset;
	private final int messageSize;
	private final String eventPrefix;
	private final int[] destinationRange;
	private final int fanoutLimit;
	private final int seed;
	private final double r1TrueProbability;
	private final double r2TrueProbability;

	private long lastSentSlot;

	/**
	 * Constructor.
	 *
	 * @param s settings
	 */
	public DisasterEventApplication(Settings s) {
		this.interval = s.getDouble(EVENT_INTERVAL_S, 30.0);
		this.offset = s.getDouble(EVENT_OFFSET_S, 0.0);
		this.messageSize = (int) s.getDouble(EVENT_SIZE_S, 4 * 1024);
		this.eventPrefix = s.getSetting(EVENT_PREFIX_S, "DEVT");
		this.seed = (int) s.getDouble(RNG_SEED_S, 20260430);
		this.r1TrueProbability = s.getDouble(R1_TRUE_PROB_S, 0.60);
		this.r2TrueProbability = s.getDouble(R2_TRUE_PROB_S, 0.80);
		this.fanoutLimit = (int) s.getDouble(FANOUT_LIMIT_S,
				Integer.MAX_VALUE);
		this.lastSentSlot = Long.MIN_VALUE;

		if (s.contains(DEST_RANGE_S)) {
			this.destinationRange = s.getCsvInts(DEST_RANGE_S, 2);
		}
		else {
			this.destinationRange = null;
		}

		super.setAppID(APP_ID);
	}

	/**
	 * Copy constructor.
	 *
	 * @param app prototype
	 */
	protected DisasterEventApplication(DisasterEventApplication app) {
		super(app);
		this.interval = app.interval;
		this.offset = app.offset;
		this.messageSize = app.messageSize;
		this.eventPrefix = app.eventPrefix;
		this.seed = app.seed;
		this.r1TrueProbability = app.r1TrueProbability;
		this.r2TrueProbability = app.r2TrueProbability;
		this.fanoutLimit = app.fanoutLimit;
		this.destinationRange = app.destinationRange != null
				? new int[] {app.destinationRange[0], app.destinationRange[1]}
				: null;
		this.lastSentSlot = Long.MIN_VALUE;
	}

	@Override
	public Message handle(Message msg, DTNHost host) {
		if (!APP_ID.equals(msg.getAppID())) {
			return msg;
		}

		if (msg.getProperty(EVENT_TYPE_PROP) == null) {
			msg.addProperty(EVENT_TYPE_PROP, EVENT_TYPE_VALUE);
		}
		return msg;
	}

	@Override
	public void update(DTNHost host) {
		TrustAwareUAVRouter router;
		double currentTime = SimClock.getTime();
		long slot;
		String region;
		int trueEventValue;
		String eventId;
		List<DTNHost> recipients;
		int sent = 0;

		if (!(host.getRouter() instanceof TrustAwareUAVRouter)) {
			return;
		}

		router = (TrustAwareUAVRouter) host.getRouter();
		if (currentTime < this.offset) {
			return;
		}

		slot = (long) Math.floor((currentTime - this.offset) / this.interval);
		if (slot <= this.lastSentSlot) {
			return;
		}

		region = router.getCurrentRegion();
		trueEventValue = generateTrueEventValue(region, slot);
		eventId = buildEventId(region, slot);
		recipients = getRecipients(host);

		router.setEventTruth(eventId, trueEventValue);

		for (DTNHost recipient : recipients) {
			Message reportMessage;
			if (recipient == null || recipient == host) {
				continue;
			}
			if (sent >= this.fanoutLimit) {
				break;
			}

			reportMessage = router.createEventMessage(recipient, eventId,
					trueEventValue, this.messageSize);
			reportMessage.setAppID(APP_ID);
			reportMessage.addProperty(EVENT_TYPE_PROP, EVENT_TYPE_VALUE);
			host.createNewMessage(reportMessage);
			sent++;
		}

		this.lastSentSlot = slot;
	}

	@Override
	public Application replicate() {
		return new DisasterEventApplication(this);
	}

	/**
	 * Builds a deterministic event id from region and time slot.
	 *
	 * @param region current region
	 * @param slot time slot
	 * @return event id
	 */
	private String buildEventId(String region, long slot) {
		return this.eventPrefix + "_" + region + "_" + slot;
	}

	/**
	 * Generates a deterministic binary event truth for one region and time
	 * slot. R2 can be configured to experience more true disaster events than
	 * R1 by using a larger probability.
	 *
	 * @param region current region
	 * @param slot event slot
	 * @return event truth in {0,1}
	 */
	private int generateTrueEventValue(String region, long slot) {
		long mixedSeed = this.seed * 1103515245L +
				slot * 2654435761L +
				(region != null ? region.hashCode() : 0);
		Random rng = new Random(mixedSeed);
		double probability = DisasterEnvironment.REGION_R2.equalsIgnoreCase(region)
				? this.r2TrueProbability : this.r1TrueProbability;

		return rng.nextDouble() < probability ? 1 : 0;
	}

	/**
	 * Selects recipients for the current report message.
	 *
	 * @param host sender host
	 * @return recipient list
	 */
	private List<DTNHost> getRecipients(DTNHost host) {
		List<DTNHost> allHosts = SimScenario.getInstance().getHosts();
		List<DTNHost> recipients = new ArrayList<DTNHost>();
		int min = 0;
		int max = allHosts.size();

		if (this.destinationRange != null) {
			min = Math.max(0, this.destinationRange[0]);
			max = Math.min(allHosts.size(), this.destinationRange[1]);
		}

		for (int i = min; i < max; i++) {
			DTNHost candidate = allHosts.get(i);
			if (candidate != host) {
				recipients.add(candidate);
			}
		}

		return recipients;
	}
}
