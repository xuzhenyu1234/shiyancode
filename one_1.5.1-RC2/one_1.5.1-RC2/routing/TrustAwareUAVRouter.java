package routing;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import core.Connection;
import core.Coord;
import core.DTNHost;
import core.Message;
import core.Settings;
import core.SimClock;
import movement.MovementModel;
import routing.trust.AttackManager;
import routing.trust.AttackType;
import routing.trust.DisasterEnvironment;
import routing.trust.TrustManager;
import routing.trust.TrustVector;

/**
 * Trust-aware UAV router skeleton for the disaster trust experiment.
 * <p>
 * This class is intentionally a bridge layer rather than a full final routing
 * protocol. Its current responsibilities are:
 * <pre>
 * 1. participate in ONE's normal ActiveRouter update loop
 * 2. track region, attack, outage, trust, and leader-related state
 * 3. expose getters that reports and future coordinators can use
 * 4. provide helper methods for event reporting and trust updates
 * </pre>
 * The forwarding strategy currently stays close to EpidemicRouter unless a
 * malicious blackhole-style action is active, in which case forwarding is
 * suppressed.
 */
public class TrustAwareUAVRouter extends ActiveRouter {
	/** Namespace for router-specific settings. */
	public static final String TRUST_ROUTER_NS = "TrustAwareUAVRouter";

	/** Setting id for original region. */
	public static final String ORIGINAL_REGION_S = "originalRegion";
	/** Setting id for initial/current region. */
	public static final String INITIAL_REGION_S = "initialRegion";
	/** Setting id for attack type. */
	public static final String ATTACK_TYPE_S = "attackType";
	/** Setting id for malicious node ratio in the current group. */
	public static final String MALICIOUS_RATIO_S = "maliciousRatio";
	/** Setting id for environment angular frequency. */
	public static final String OMEGA_S = "omega";
	/** Setting id for environment noise half-width. */
	public static final String ETA_S = "eta";
	/** Setting id for environment deterministic seed. */
	public static final String ENV_SEED_S = "seed";
	/** Setting id for environment-aware attack threshold. */
	public static final String TAU_ENV_S = "tauEnv";
	/** Setting id for ON/OFF attack period. */
	public static final String ON_OFF_PERIOD_S = "onOffPeriod";
	/** Setting id for ON/OFF malicious ratio. */
	public static final String ON_OFF_RATIO_S = "onOffMaliciousRatio";
	/** Trust namespace for scalar LT weights. */
	public static final String TRUST_NS = "Trust";
	/** Experiment namespace for batch-tagged scalar parameters. */
	public static final String EXPERIMENT_NS = "Experiment";
	/** Scalar LT weight keys. */
	public static final String LOCAL_AC_S = "aC";
	public static final String LOCAL_AE_S = "aE";
	public static final String LOCAL_AD_S = "aD";
	/** Setting id for region 1 bounds. */
	public static final String REGION1_BOUNDS_S = "bounds";
	/** Setting id for region 2 bounds. */
	public static final String REGION2_BOUNDS_S = "bounds";

	/** Message property key for event id. */
	public static final String EVENT_ID_PROP = "trust.eventId";
	/** Message property key for event report value. */
	public static final String EVENT_REPORT_PROP = "trust.eventReport";
	/** Message property key for reporter id. */
	public static final String REPORTER_ID_PROP = "trust.reporterId";
	/** Message property key for region. */
	public static final String REGION_PROP = "trust.region";
	/** Message property key for simulated outage probability. */
	public static final String PINT_PROP = "trust.pint";

	private final Map<Integer, TrustVector> trustVectors;
	private final Map<Integer, Double> localTrustValues;
	private final Map<Integer, Double> globalTrustValues;
	private final Map<String, Map<Integer, Integer>> eventReports;
	private final Map<String, Integer> eventTruths;

	private final AttackManager attackManager;
	private final DisasterEnvironment disasterEnvironment;
	private final AttackType attackType;
	private final RegionBounds region1Bounds;
	private final RegionBounds region2Bounds;
	private final double localAC;
	private final double localAE;
	private final double localAD;
	private final double maliciousRatio;

	private String originalRegion;
	private String currentRegion;
	private double currentPint;
	private double lastRegionChangeTime;
	private boolean trustFlaggedMalicious;

	private int selectedLeaderId;
	private double selectedLeaderTrust;
	private boolean leaderChanged;
	private boolean leaderFlag;
	private boolean selectedLeaderMalicious;

	/**
	 * Constructor.
	 *
	 * @param s settings object
	 */
	public TrustAwareUAVRouter(Settings s) {
		super(s);

		Settings routerSettings = new Settings(TRUST_ROUTER_NS);
		Settings trustSettings = new Settings(TRUST_NS);
		Settings experimentSettings = new Settings(EXPERIMENT_NS);
		double omega = routerSettings.getDouble(OMEGA_S, 0.20);
		double eta = routerSettings.getDouble(ETA_S, 0.05);
		long envSeed = (long) routerSettings.getDouble(ENV_SEED_S, 20260430.0);
		double tauEnv = routerSettings.getDouble(TAU_ENV_S,
				AttackManager.DEFAULT_TAU_ENV);
		double onOffPeriod = routerSettings.getDouble(ON_OFF_PERIOD_S,
				AttackManager.DEFAULT_ON_OFF_PERIOD);
		double onOffRatio = routerSettings.getDouble(ON_OFF_RATIO_S,
				AttackManager.DEFAULT_ON_OFF_MALICIOUS_RATIO);

		this.originalRegion = s.getSetting(ORIGINAL_REGION_S,
				s.getSetting(INITIAL_REGION_S, DisasterEnvironment.REGION_R1));
		this.currentRegion = s.getSetting(INITIAL_REGION_S, this.originalRegion);
		this.attackType = parseAttackType(
				s.getSetting(ATTACK_TYPE_S, AttackType.FALSE_INJECTION.name()));
		this.attackManager = new AttackManager(tauEnv, onOffPeriod, onOffRatio);
		this.disasterEnvironment = new DisasterEnvironment(omega, eta, envSeed);
		this.region1Bounds = readRegionBounds("Region1");
		this.region2Bounds = readRegionBounds("Region2");
		this.localAC = trustSettings.getDouble(LOCAL_AC_S, 0.25);
		this.localAE = trustSettings.getDouble(LOCAL_AE_S, 0.25);
		this.localAD = trustSettings.getDouble(LOCAL_AD_S, 0.25);
		this.maliciousRatio = resolveMaliciousRatio(s, experimentSettings);

		this.trustVectors = new LinkedHashMap<Integer, TrustVector>();
		this.localTrustValues = new LinkedHashMap<Integer, Double>();
		this.globalTrustValues = new LinkedHashMap<Integer, Double>();
		this.eventReports = new HashMap<String, Map<Integer, Integer>>();
		this.eventTruths = new HashMap<String, Integer>();

		this.currentPint = 0.0;
		this.lastRegionChangeTime = -1.0;
		this.trustFlaggedMalicious = false;
		this.selectedLeaderId = -1;
		this.selectedLeaderTrust = 0.0;
		this.leaderChanged = false;
		this.leaderFlag = false;
		this.selectedLeaderMalicious = false;
	}

	/**
	 * Copy constructor.
	 *
	 * @param prototype router prototype
	 */
	protected TrustAwareUAVRouter(TrustAwareUAVRouter prototype) {
		super(prototype);
		this.originalRegion = prototype.originalRegion;
		this.currentRegion = prototype.currentRegion;
		this.attackType = prototype.attackType;
		this.attackManager = prototype.attackManager;
		this.disasterEnvironment = prototype.disasterEnvironment;
		this.region1Bounds = prototype.region1Bounds;
		this.region2Bounds = prototype.region2Bounds;
		this.localAC = prototype.localAC;
		this.localAE = prototype.localAE;
		this.localAD = prototype.localAD;
		this.maliciousRatio = prototype.maliciousRatio;

		this.trustVectors = new LinkedHashMap<Integer, TrustVector>();
		this.localTrustValues = new LinkedHashMap<Integer, Double>();
		this.globalTrustValues = new LinkedHashMap<Integer, Double>();
		this.eventReports = new HashMap<String, Map<Integer, Integer>>();
		this.eventTruths = new HashMap<String, Integer>();

		this.currentPint = 0.0;
		this.lastRegionChangeTime = -1.0;
		this.trustFlaggedMalicious = false;
		this.selectedLeaderId = -1;
		this.selectedLeaderTrust = 0.0;
		this.leaderChanged = false;
		this.leaderFlag = false;
		this.selectedLeaderMalicious = false;
	}

	@Override
	public void changedConnection(Connection con) {
		super.changedConnection(con);

		if (con.isUp()) {
			DTNHost other = con.getOtherNode(getHost());
			ensureTrustEntry(other.getAddress());
		}
	}

	@Override
	public boolean createNewMessage(Message m) {
		tagMessageContext(m);
		return super.createNewMessage(m);
	}

	@Override
	public Message messageTransferred(String id, DTNHost from) {
		Message message = super.messageTransferred(id, from);

		ensureTrustEntry(from.getAddress());
		consumeEventReport(message, from);

		if (isActiveBlackhole() && message.getTo() != getHost()) {
			if (hasMessage(message.getId())) {
				deleteMessage(message.getId(), true);
			}
		}

		return message;
	}

	@Override
	public void update() {
		super.update();

		ensureTrustEntry(getHost().getAddress());
		updateCurrentRegion();
		updateCurrentPint();
		ageKnownTrust();

		if (isTransferring() || !canStartTransfer()) {
			return;
		}

		if (isActiveBlackhole()) {
			return;
		}

		if (exchangeDeliverableMessages() != null) {
			return;
		}

		tryAllMessagesToAllConnections();
	}

	@Override
	public TrustAwareUAVRouter replicate() {
		return new TrustAwareUAVRouter(this);
	}

	/**
	 * Returns all trust vectors maintained by this router.
	 *
	 * @return target-id keyed trust vector map
	 */
	public Map<Integer, TrustVector> getTrustVectors() {
		return Collections.unmodifiableMap(this.trustVectors);
	}

	/**
	 * Alias for report compatibility.
	 *
	 * @return target-id keyed trust vector map
	 */
	public Map<Integer, TrustVector> getLocalTrustVectors() {
		return getTrustVectors();
	}

	/**
	 * Returns local scalar trust values.
	 *
	 * @return target-id keyed local trust map
	 */
	public Map<Integer, Double> getLocalTrustValues() {
		return Collections.unmodifiableMap(this.localTrustValues);
	}

	/**
	 * Returns global trust values.
	 *
	 * @return target-id keyed global trust map
	 */
	public Map<Integer, Double> getGlobalTrustValues() {
		return Collections.unmodifiableMap(this.globalTrustValues);
	}

	/**
	 * Returns whether this node is currently considered malicious.
	 *
	 * @return true if the active attack condition is on
	 */
	public boolean isMalicious() {
		return this.trustFlaggedMalicious || isMaliciousNode();
	}

	/**
	 * Returns whether this node belongs to the malicious subset configured for
	 * its host group.
	 *
	 * @return true if this node is malicious by identity
	 */
	public boolean isMaliciousNode() {
		if (this.maliciousRatio <= 0.0) {
			return false;
		}
		if (this.maliciousRatio >= 1.0) {
			return true;
		}

		return deterministicUnit(getHost().getAddress()) < this.maliciousRatio;
	}

	/**
	 * Returns whether this node is malicious and its configured attack is
	 * currently active in the present context.
	 *
	 * @return true if the node performs a malicious action now
	 */
	public boolean isAttackActive() {
		if (!isMaliciousNode()) {
			return false;
		}

		return this.attackManager.isMaliciousAction(
				getHost().getAddress(),
				this.attackType,
				SimClock.getTime(),
				this.currentPint,
				this.currentRegion,
				this.originalRegion);
	}

	/**
	 * Returns whether this node is currently marked malicious by the global
	 * trust policy.
	 *
	 * @return true if the node is trust-flagged malicious
	 */
	public boolean isTrustFlaggedMalicious() {
		return this.trustFlaggedMalicious;
	}

	/**
	 * Returns whether this node is currently marked as leader.
	 *
	 * @return true if this node is the selected leader
	 */
	public boolean isLeader() {
		return this.leaderFlag;
	}

	/**
	 * Returns the current region as inferred from movement / settings.
	 *
	 * @return current region id
	 */
	public String getCurrentRegion() {
		return this.currentRegion;
	}

	/**
	 * Returns the original region configured for this node.
	 *
	 * @return original region id
	 */
	public String getOriginalRegion() {
		return this.originalRegion;
	}

	/**
	 * Returns the configured attack type.
	 *
	 * @return attack type enum
	 */
	public AttackType getAttackType() {
		return this.attackType;
	}

	/**
	 * Returns the host that owns this router.
	 *
	 * @return owning host
	 */
	public DTNHost getNodeHost() {
		return getHost();
	}

	/**
	 * Returns the owning node id.
	 *
	 * @return node id
	 */
	public int getNodeId() {
		return getHost().getAddress();
	}

	/**
	 * Returns the current outage probability used by this node context.
	 *
	 * @return outage probability
	 */
	public double getCurrentPint() {
		return this.currentPint;
	}

	/**
	 * Returns the simulation time when the node most recently entered a new
	 * region, or -1 if it has not changed region yet.
	 *
	 * @return last region-change time
	 */
	public double getLastRegionChangeTime() {
		return this.lastRegionChangeTime;
	}

	/**
	 * Returns the selected leader id known to this router.
	 *
	 * @return leader id, or -1 if unknown
	 */
	public int getSelectedLeaderId() {
		return this.selectedLeaderId;
	}

	/**
	 * Returns the current leader trust score known to this router.
	 *
	 * @return leader trust score
	 */
	public double getSelectedLeaderTrust() {
		return this.selectedLeaderTrust;
	}

	/**
	 * Returns whether the last leader update changed the leader.
	 *
	 * @return true if leader changed
	 */
	public boolean isLeaderChanged() {
		return this.leaderChanged;
	}

	/**
	 * Returns whether the selected leader is malicious.
	 *
	 * @return true if the selected leader is malicious
	 */
	public boolean isSelectedLeaderMalicious() {
		return this.selectedLeaderMalicious;
	}

	/**
	 * Records or overwrites a target trust vector and recomputes its scalar LT.
	 *
	 * @param targetId target node id
	 * @param trust trust vector
	 * @param aC communication weight
	 * @param aE environmental weight
	 * @param aD distrust/data weight
	 */
	public void setTrustVector(int targetId, TrustVector trust, double aC,
			double aE, double aD) {
		TrustVector safeTrust = trust != null ? trust.copy()
				: new TrustVector(0.25, 0.25, 0.25, 0.25);
		this.trustVectors.put(Integer.valueOf(targetId), safeTrust);
		this.localTrustValues.put(Integer.valueOf(targetId),
				Double.valueOf(TrustManager.localTrustValue(safeTrust, aC, aE,
						aD)));
	}

	/**
	 * Updates only the scalar local trust value for a target.
	 *
	 * @param targetId target node id
	 * @param localTrust local trust scalar
	 */
	public void setLocalTrustValue(int targetId, double localTrust) {
		this.localTrustValues.put(Integer.valueOf(targetId),
				Double.valueOf(localTrust));
	}

	/**
	 * Updates one global trust value.
	 *
	 * @param targetId target node id
	 * @param globalTrust global trust scalar
	 */
	public void setGlobalTrustValue(int targetId, double globalTrust) {
		this.globalTrustValues.put(Integer.valueOf(targetId),
				Double.valueOf(globalTrust));
	}

	/**
	 * Replaces the entire global trust map.
	 *
	 * @param values target-id keyed global trust values
	 */
	public void setGlobalTrustValues(Map<Integer, Double> values) {
		this.globalTrustValues.clear();
		if (values != null) {
			this.globalTrustValues.putAll(values);
		}
	}

	/**
	 * Updates the node's trust-based malicious mark.
	 *
	 * @param flagged true if the node should be considered malicious by trust
	 */
	public void setTrustFlaggedMalicious(boolean flagged) {
		this.trustFlaggedMalicious = flagged;
	}

	/**
	 * Updates leader-related state on this router.
	 *
	 * @param leaderId selected leader id
	 * @param leaderTrust selected leader trust
	 * @param changed whether leader changed this round
	 * @param leaderMalicious whether the selected leader is malicious
	 */
	public void setLeaderState(int leaderId, double leaderTrust,
			boolean changed, boolean leaderMalicious) {
		this.selectedLeaderId = leaderId;
		this.selectedLeaderTrust = leaderTrust;
		this.leaderChanged = changed;
		this.selectedLeaderMalicious = leaderMalicious;
		this.leaderFlag = getHost().getAddress() == leaderId;
	}

	/**
	 * Records a binary event truth for later comparison with received reports.
	 *
	 * @param eventId event id
	 * @param trueValue event truth in {0,1}
	 */
	public void setEventTruth(String eventId, int trueValue) {
		if (eventId == null) {
			return;
		}
		this.eventTruths.put(eventId, Integer.valueOf(trueValue == 0 ? 0 : 1));
	}

	/**
	 * Returns the locally known event truth map.
	 *
	 * @return event truth map
	 */
	public Map<String, Integer> getEventTruths() {
		return Collections.unmodifiableMap(this.eventTruths);
	}

	/**
	 * Returns the collected event reports.
	 *
	 * @return event report map keyed by event id then reporter id
	 */
	public Map<String, Map<Integer, Integer>> getEventReports() {
		return Collections.unmodifiableMap(this.eventReports);
	}

	/**
	 * Returns a deep snapshot of collected event reports and clears the
	 * internal buffer so the next coordination round only processes fresh
	 * observations.
	 *
	 * @return deep copy of event reports
	 */
	public Map<String, Map<Integer, Integer>> consumeEventReports() {
		Map<String, Map<Integer, Integer>> snapshot =
				new LinkedHashMap<String, Map<Integer, Integer>>();

		for (Map.Entry<String, Map<Integer, Integer>> entry :
				this.eventReports.entrySet()) {
			snapshot.put(entry.getKey(),
					new LinkedHashMap<Integer, Integer>(entry.getValue()));
		}

		this.eventReports.clear();
		return snapshot;
	}

	/**
	 * Produces a report value under the current attack context.
	 *
	 * @param trueEventValue event truth in {0,1}
	 * @return event report in {0,1}
	 */
	public int generateEventReportValue(int trueEventValue) {
		if (!isMaliciousNode()) {
			return trueEventValue == 0 ? 0 : 1;
		}

		return this.attackManager.generateEventReport(
				getHost().getAddress(),
				trueEventValue,
				this.attackType,
				SimClock.getTime(),
				this.currentPint,
				this.currentRegion,
				this.originalRegion);
	}

	/**
	 * Builds a basic event message and annotates it with report metadata.
	 *
	 * @param to recipient
	 * @param eventId event identifier
	 * @param trueEventValue true event value in {0,1}
	 * @param size message size in bytes
	 * @return prepared message
	 */
	public Message createEventMessage(DTNHost to, String eventId,
			int trueEventValue, int size) {
		int reportValue = generateEventReportValue(trueEventValue);
		Message message = new Message(getHost(), to, eventId, size);

		message.addProperty(EVENT_ID_PROP, eventId);
		message.addProperty(EVENT_REPORT_PROP, Integer.valueOf(reportValue));
		message.addProperty(REPORTER_ID_PROP,
				Integer.valueOf(getHost().getAddress()));
		message.addProperty(REGION_PROP, this.currentRegion);
		message.addProperty(PINT_PROP, Double.valueOf(this.currentPint));
		return message;
	}

	/**
	 * Returns the outage probability toward another node at the current time.
	 *
	 * @param other other host
	 * @return outage probability
	 */
	public double getOutageProbabilityTo(DTNHost other) {
		String region = this.currentRegion;
		double time = SimClock.getTime();

		if (other == null) {
			return this.disasterEnvironment.getOutageProbability(
					getHost().getAddress(),
					getHost().getAddress(),
					time,
					region);
		}

		return this.disasterEnvironment.getOutageProbability(
				getHost().getAddress(),
				other.getAddress(),
				time,
				region);
	}

	/**
	 * Returns a snapshot of connected neighbors.
	 *
	 * @return connected neighbors
	 */
	public List<DTNHost> getConnectedNeighbors() {
		List<DTNHost> neighbors = new ArrayList<DTNHost>();

		for (Connection connection : getConnections()) {
			neighbors.add(connection.getOtherNode(getHost()));
		}
		return neighbors;
	}

	/**
	 * Ensures a trust entry exists for the given target.
	 *
	 * @param targetId target node id
	 */
	private void ensureTrustEntry(int targetId) {
		Integer key = Integer.valueOf(targetId);

		if (!this.trustVectors.containsKey(key)) {
			TrustVector trust = TrustManager.initialTrust(0.0, 0.0,
					this.currentPint, 0.5);
			this.trustVectors.put(key, trust);
			this.localTrustValues.put(key,
					Double.valueOf(TrustManager.localTrustValue(trust,
							this.localAC, this.localAE, this.localAD)));
		}
	}

	/**
	 * Adds message properties that are useful for trust-aware experiments.
	 *
	 * @param message message to tag
	 */
	private void tagMessageContext(Message message) {
		if (message.getProperty(REGION_PROP) == null) {
			message.addProperty(REGION_PROP, this.currentRegion);
		}
		if (message.getProperty(PINT_PROP) == null) {
			message.addProperty(PINT_PROP, Double.valueOf(this.currentPint));
		}
		if (message.getProperty(REPORTER_ID_PROP) == null) {
			message.addProperty(REPORTER_ID_PROP,
					Integer.valueOf(getHost().getAddress()));
		}
	}

	/**
	 * Consumes one received event report if the message contains event metadata.
	 *
	 * @param message transferred message
	 * @param from sender host
	 */
	private void consumeEventReport(Message message, DTNHost from) {
		Object eventIdObj = message.getProperty(EVENT_ID_PROP);
		Object reportObj = message.getProperty(EVENT_REPORT_PROP);
		Integer reporterId = extractInteger(message.getProperty(REPORTER_ID_PROP));
		String eventId;
		int reportValue;

		if (eventIdObj == null || reportObj == null) {
			return;
		}

		eventId = eventIdObj.toString();
		reportValue = extractInteger(reportObj) != null ?
				extractInteger(reportObj).intValue() : 0;
		if (reporterId == null) {
			reporterId = Integer.valueOf(from.getAddress());
		}

		if (!this.eventReports.containsKey(eventId)) {
			this.eventReports.put(eventId,
					new LinkedHashMap<Integer, Integer>());
		}
		this.eventReports.get(eventId).put(reporterId,
				Integer.valueOf(reportValue == 0 ? 0 : 1));
	}

	/**
	 * Updates current region using the host location and configured region
	 * bounds.
	 */
	private void updateCurrentRegion() {
		Coord location = getHost().getLocation();
		String newRegion = this.currentRegion;

		if (this.region1Bounds.contains(location)) {
			newRegion = DisasterEnvironment.REGION_R1;
		}
		else if (this.region2Bounds.contains(location)) {
			newRegion = DisasterEnvironment.REGION_R2;
		}

		if (!newRegion.equalsIgnoreCase(this.currentRegion)) {
			this.currentRegion = newRegion;
			this.lastRegionChangeTime = SimClock.getTime();
		}
	}

	/**
	 * Updates the router-level outage context.
	 */
	private void updateCurrentPint() {
		List<Connection> connections = getConnections();
		double sum = 0.0;

		if (connections.isEmpty()) {
			this.currentPint = this.disasterEnvironment.getOutageProbability(
					getHost().getAddress(),
					getHost().getAddress(),
					SimClock.getTime(),
					this.currentRegion);
			return;
		}

		for (Connection connection : connections) {
			sum += getOutageProbabilityTo(connection.getOtherNode(getHost()));
		}

		this.currentPint = sum / connections.size();
	}

	/**
	 * Applies a lightweight time decay to currently known trust vectors so the
	 * state evolves even before the coordinator is added.
	 */
	private void ageKnownTrust() {
		for (Map.Entry<Integer, TrustVector> entry : this.trustVectors.entrySet()) {
			TrustVector decayed = TrustManager.timeDecay(
					entry.getValue(),
					SimClock.getTime(),
					Math.max(0.0, SimClock.getTime() - 1.0),
					0.05,
					0.20);
			entry.setValue(decayed);
			this.localTrustValues.put(entry.getKey(),
					Double.valueOf(TrustManager.localTrustValue(decayed,
							this.localAC, this.localAE, this.localAD)));
		}
	}

	/**
	 * Returns whether forwarding should be suppressed due to a blackhole-style
	 * malicious action.
	 *
	 * @return true if forwarding is suppressed
	 */
	private boolean isActiveBlackhole() {
		return this.attackType == AttackType.BLACKHOLE && isAttackActive();
	}

	/**
	 * Reads region bounds from settings, falling back to the whole world if no
	 * explicit bounds exist.
	 *
	 * @param namespace region namespace
	 * @return parsed region bounds
	 */
	private RegionBounds readRegionBounds(String namespace) {
		Settings settings = new Settings(namespace);
		int[] worldSize = new Settings(MovementModel.MOVEMENT_MODEL_NS)
				.getCsvInts(MovementModel.WORLD_SIZE, 2);
		int[] bounds;

		if (settings.contains(REGION1_BOUNDS_S)) {
			bounds = settings.getCsvInts(REGION1_BOUNDS_S, 4);
			return new RegionBounds(bounds[0], bounds[1], bounds[2], bounds[3]);
		}

		return new RegionBounds(0, 0, worldSize[0], worldSize[1]);
	}

	/**
	 * Parses an attack type value safely.
	 *
	 * @param value raw attack type string
	 * @return parsed attack type
	 */
	private AttackType parseAttackType(String value) {
		try {
			return AttackType.valueOf(value.trim().toUpperCase());
		}
		catch (Exception e) {
			return AttackType.FALSE_INJECTION;
		}
	}

	/**
	 * Extracts an integer from an object if possible.
	 *
	 * @param value raw value
	 * @return extracted integer or null
	 */
	private Integer extractInteger(Object value) {
		if (value instanceof Number) {
			return Integer.valueOf(((Number) value).intValue());
		}
		try {
			return value != null ? Integer.valueOf(value.toString()) : null;
		}
		catch (NumberFormatException e) {
			return null;
		}
	}

	/**
	 * Maps a stable string key to a deterministic unit value in [0,1).
	 *
	 * @param key stable node/group key
	 * @return deterministic unit value
	 */
	private double deterministicUnit(int nodeId) {
		long mixed = mix(0x9E3779B97F4A7C15L ^
				((long) nodeId * 1103515245L));
		long bits = (mixed >>> 11) & ((1L << 53) - 1);
		return bits / (double) (1L << 53);
	}

	/**
	 * Clamps a probability-like value to [0,1].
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
	 * Resolves malicious ratio from the most specific available setting.
	 * Group-local numeric values are preferred. If the group setting contains a
	 * non-numeric placeholder, the method falls back to Experiment namespace.
	 *
	 * @param groupSettings current group settings
	 * @param experimentSettings experiment settings
	 * @return clamped malicious ratio
	 */
	private double resolveMaliciousRatio(Settings groupSettings,
			Settings experimentSettings) {
		String rawGroupRatio = groupSettings.getSetting(MALICIOUS_RATIO_S, null);
		double parsedGroupRatio = parseDoubleOrNaN(rawGroupRatio);

		if (!Double.isNaN(parsedGroupRatio)) {
			return clamp01(parsedGroupRatio);
		}

		return clamp01(experimentSettings.getDouble(MALICIOUS_RATIO_S, 0.0));
	}

	/**
	 * Parses a double value, returning NaN if the input is missing or not a
	 * plain numeric literal.
	 *
	 * @param rawValue raw settings string
	 * @return parsed value or NaN
	 */
	private double parseDoubleOrNaN(String rawValue) {
		if (rawValue == null) {
			return Double.NaN;
		}

		try {
			return Double.parseDouble(rawValue.trim());
		}
		catch (NumberFormatException e) {
			return Double.NaN;
		}
	}

	/**
	 * Mixes bits for deterministic node-role assignment.
	 *
	 * @param value raw bits
	 * @return mixed bits
	 */
	private long mix(long value) {
		long z = value + 0x9E3779B97F4A7C15L;
		z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
		z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
		return z ^ (z >>> 31);
	}

	/**
	 * Simple axis-aligned region bounds.
	 */
	private static class RegionBounds {
		private final double minX;
		private final double minY;
		private final double maxX;
		private final double maxY;

		private RegionBounds(double minX, double minY, double maxX,
				double maxY) {
			this.minX = Math.min(minX, maxX);
			this.minY = Math.min(minY, maxY);
			this.maxX = Math.max(minX, maxX);
			this.maxY = Math.max(minY, maxY);
		}

		private boolean contains(Coord coord) {
			return coord != null &&
					coord.getX() >= this.minX &&
					coord.getX() <= this.maxX &&
					coord.getY() >= this.minY &&
					coord.getY() <= this.maxY;
		}
	}
}
