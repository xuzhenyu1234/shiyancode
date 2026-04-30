package routing.trust;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import core.DTNHost;
import core.Settings;
import core.UpdateListener;
import routing.MessageRouter;
import routing.TrustAwareUAVRouter;

/**
 * Coordinates the trust experiment at the end of each simulation cycle.
 * <p>
 * Responsibilities:
 * <pre>
 * 1. consume event reports collected by each TrustAwareUAVRouter
 * 2. update local trust using EventManager
 * 3. aggregate global trust using GlobalTrustAggregator
 * 4. elect or keep the leader using LeaderElection
 * 5. write leader/global state back to all trust-aware routers
 * </pre>
 */
public class TrustCoordinator implements UpdateListener {
	/** Trust settings namespace. */
	public static final String TRUST_NS = "Trust";

	/** Settings for local trust update. */
	public static final String THETA_H_S = "thetaH";
	public static final String THETA_L_S = "thetaL";
	public static final String EVENT_ALPHA_S = "alphaEvent";
	public static final String EVENT_BETA_S = "betaEvent";
	public static final String EVENT_GAMMA_S = "gammaEvent";
	public static final String LOCAL_AC_S = "aC";
	public static final String LOCAL_AE_S = "aE";
	public static final String LOCAL_AD_S = "aD";

	/** Settings for leader election. */
	public static final String TAU_T_S = "tauT";
	public static final String ALPHA_LEADER_S = "alphaLeader";
	public static final String BETA_LEADER_S = "betaLeader";
	public static final String GAMMA_LEADER_S = "gammaLeader";
	public static final String CROSS_DOMAIN_PENALTY_S = "crossDomainPenalty";
	public static final String DELTA_SWITCH_S = "deltaSwitch";
	public static final String GLOBAL_MALICIOUS_THRESHOLD_S =
			"globalTrustMaliciousThreshold";
	public static final String REGION_LEADER_COOLDOWN_S =
			"regionLeaderCooldown";

	private final double thetaH;
	private final double thetaL;
	private final double eventAlpha;
	private final double eventBeta;
	private final double eventGamma;
	private final double localAC;
	private final double localAE;
	private final double localAD;
	private final double globalMaliciousThreshold;
	private final double regionLeaderCooldown;

	private final GlobalTrustAggregator aggregator;
	private final LeaderElection leaderElection;

	private int currentLeaderId;

	/**
	 * Creates the coordinator using values from the Trust settings namespace.
	 */
	public TrustCoordinator() {
		Settings trustSettings = new Settings(TRUST_NS);

		this.thetaH = trustSettings.getDouble(THETA_H_S, 0.70);
		this.thetaL = trustSettings.getDouble(THETA_L_S, 0.30);
		this.eventAlpha = trustSettings.getDouble(EVENT_ALPHA_S, 0.30);
		this.eventBeta = trustSettings.getDouble(EVENT_BETA_S, 0.50);
		this.eventGamma = trustSettings.getDouble(EVENT_GAMMA_S, 0.20);
		this.localAC = trustSettings.getDouble(LOCAL_AC_S, 0.25);
		this.localAE = trustSettings.getDouble(LOCAL_AE_S, 0.25);
		this.localAD = trustSettings.getDouble(LOCAL_AD_S, 0.25);
		this.globalMaliciousThreshold = trustSettings.getDouble(
				GLOBAL_MALICIOUS_THRESHOLD_S,
				trustSettings.getDouble(TAU_T_S, 0.60));
		this.regionLeaderCooldown = Math.max(0.0, trustSettings.getDouble(
				REGION_LEADER_COOLDOWN_S, 30.0));

		this.aggregator = new GlobalTrustAggregator();
		this.leaderElection = new LeaderElection(
				trustSettings.getDouble(TAU_T_S, 0.60),
				trustSettings.getDouble(ALPHA_LEADER_S, 0.50),
				trustSettings.getDouble(BETA_LEADER_S, 0.30),
				trustSettings.getDouble(GAMMA_LEADER_S, 0.20),
				trustSettings.getDouble(CROSS_DOMAIN_PENALTY_S, 0.80),
				trustSettings.getDouble(DELTA_SWITCH_S, 0.05));
		this.currentLeaderId = -1;
	}

	/**
	 * End-of-cycle coordination entry point.
	 *
	 * @param hosts all hosts in the world
	 */
	public void updated(List<DTNHost> hosts) {
		List<TrustAwareUAVRouter> routers = collectTrustRouters(hosts);

		if (routers.isEmpty()) {
			return;
		}

		updateLocalTrust(routers);
		Map<Integer, Double> globalTrustMap = aggregateGlobalTrust(routers);
		applyMaliciousMarks(routers, globalTrustMap);
		LeaderElection.ElectionResult electionResult =
				electLeader(routers, globalTrustMap);

		applyGlobalTrust(routers, globalTrustMap);
		applyLeaderState(routers, electionResult, globalTrustMap);
	}

	/**
	 * Updates local trust values from event reports using trust-weighted
	 * consensus.
	 *
	 * @param routers trust-aware routers
	 */
	private void updateLocalTrust(List<TrustAwareUAVRouter> routers) {
		for (TrustAwareUAVRouter observer : routers) {
			Map<String, Map<Integer, Integer>> eventReports =
					observer.consumeEventReports();

			for (Map.Entry<String, Map<Integer, Integer>> eventEntry :
					eventReports.entrySet()) {
				Map<Integer, Integer> reports = eventEntry.getValue();

				for (Map.Entry<Integer, Integer> judgedEntry : reports.entrySet()) {
					int targetId = judgedEntry.getKey().intValue();
					List<Double> weights = new ArrayList<Double>();
					List<Integer> values = new ArrayList<Integer>();
					TrustVector currentTrust;
					EventJudgement judgement;
					TrustVector updatedTrust;
					double localTrust;

					for (Map.Entry<Integer, Integer> neighborEntry :
							reports.entrySet()) {
						if (neighborEntry.getKey().intValue() == targetId) {
							continue;
						}
						weights.add(Double.valueOf(
								getObserverTrustWeight(observer,
										neighborEntry.getKey().intValue())));
						values.add(neighborEntry.getValue());
					}

					if (weights.isEmpty()) {
						continue;
					}

					judgement = EventManager.judgeReport(
							judgedEntry.getValue().intValue(),
							EventManager.consensusProbability(weights, values),
							this.thetaH,
							this.thetaL);

					currentTrust = observer.getTrustVectors().get(
							Integer.valueOf(targetId));
					if (currentTrust == null) {
						currentTrust = TrustManager.initialTrust(0.0, 0.0,
								observer.getCurrentPint(), 0.5);
					}

					updatedTrust = EventManager.updateTrust(
							currentTrust,
							judgement,
							this.eventAlpha,
							this.eventBeta,
							this.eventGamma);
					localTrust = TrustManager.localTrustValue(updatedTrust,
							this.localAC, this.localAE, this.localAD);

					observer.setTrustVector(targetId, updatedTrust,
							this.localAC, this.localAE, this.localAD);
					observer.setLocalTrustValue(targetId, localTrust);
				}
			}
		}
	}

	/**
	 * Aggregates global trust for every candidate target node.
	 *
	 * @param routers trust-aware routers
	 * @return target-id keyed global trust map
	 */
	private Map<Integer, Double> aggregateGlobalTrust(
			List<TrustAwareUAVRouter> routers) {
		Map<Integer, Double> globalTrustMap =
				new LinkedHashMap<Integer, Double>();

		for (TrustAwareUAVRouter targetRouter : routers) {
			int targetId = targetRouter.getNodeId();
			List<GlobalTrustAggregator.RecommendationInput> inputs =
					new ArrayList<GlobalTrustAggregator.RecommendationInput>();
			GlobalTrustAggregator.AggregationResult result;

			for (TrustAwareUAVRouter recommender : routers) {
				Double localTrust = recommender.getLocalTrustValues().get(
						Integer.valueOf(targetId));

				if (localTrust == null) {
					continue;
				}

				inputs.add(new GlobalTrustAggregator.RecommendationInput(
						recommender.getNodeId(),
						localTrust.doubleValue(),
						computeRecommenderReliability(recommender),
						computeCommunicationQuality(recommender),
						computeSimilarity(recommender, targetRouter)));
			}

			if (inputs.isEmpty()) {
				globalTrustMap.put(Integer.valueOf(targetId), Double.valueOf(0.0));
				continue;
			}

			result = this.aggregator.aggregate(inputs);
			globalTrustMap.put(Integer.valueOf(targetId),
					Double.valueOf(result.globalTrust));
		}

		return globalTrustMap;
	}

	/**
	 * Elects the leader from the aggregated global trust values.
	 *
	 * @param routers trust-aware routers
	 * @param globalTrustMap target-id keyed global trust values
	 * @return election result
	 */
	private LeaderElection.ElectionResult electLeader(
			List<TrustAwareUAVRouter> routers,
			Map<Integer, Double> globalTrustMap) {
		Map<Integer, LeaderElection.NodeMetrics> metrics =
				new LinkedHashMap<Integer, LeaderElection.NodeMetrics>();

		for (TrustAwareUAVRouter router : routers) {
			int nodeId = router.getNodeId();
			double globalTrust = getDouble(globalTrustMap.get(
					Integer.valueOf(nodeId)), 0.0);

			metrics.put(Integer.valueOf(nodeId),
					new LeaderElection.NodeMetrics(
							globalTrust,
							computeStability(router),
							computeCommunicationQuality(router),
							isCrossDomain(router),
							isLeaderEligible(router, globalTrust)));
		}

		return this.leaderElection.elect(metrics, this.currentLeaderId);
	}

	/**
	 * Marks nodes as malicious if their aggregated global trust falls below the
	 * configured threshold.
	 *
	 * @param routers trust-aware routers
	 * @param globalTrustMap target-id keyed global trust values
	 */
	private void applyMaliciousMarks(List<TrustAwareUAVRouter> routers,
			Map<Integer, Double> globalTrustMap) {
		for (TrustAwareUAVRouter router : routers) {
			double globalTrust = getDouble(globalTrustMap.get(
					Integer.valueOf(router.getNodeId())), 0.0);
			router.setTrustFlaggedMalicious(
					clamp01(globalTrust) < this.globalMaliciousThreshold);
		}
	}

	/**
	 * Writes global trust values back to all routers.
	 *
	 * @param routers trust-aware routers
	 * @param globalTrustMap target-id keyed global trust values
	 */
	private void applyGlobalTrust(List<TrustAwareUAVRouter> routers,
			Map<Integer, Double> globalTrustMap) {
		for (TrustAwareUAVRouter router : routers) {
			router.setGlobalTrustValues(globalTrustMap);
		}
	}

	/**
	 * Writes leader state back to all routers and updates the coordinator's
	 * current leader memory.
	 *
	 * @param routers trust-aware routers
	 * @param electionResult leader-election result
	 * @param globalTrustMap target-id keyed global trust values
	 */
	private void applyLeaderState(List<TrustAwareUAVRouter> routers,
			LeaderElection.ElectionResult electionResult,
			Map<Integer, Double> globalTrustMap) {
		int leaderId = electionResult.selectedLeaderId;
		double leaderTrust = getDouble(globalTrustMap.get(
				Integer.valueOf(leaderId)), 0.0);
		boolean leaderMalicious = false;

		for (TrustAwareUAVRouter router : routers) {
			if (router.getNodeId() == leaderId) {
				leaderMalicious = router.isMalicious();
				break;
			}
		}

		for (TrustAwareUAVRouter router : routers) {
			router.setLeaderState(leaderId, leaderTrust,
					electionResult.leaderChanged, leaderMalicious);
		}

		this.currentLeaderId = leaderId;
	}

	/**
	 * Collects only routers that participate in the trust experiment.
	 *
	 * @param hosts all hosts
	 * @return trust-aware routers
	 */
	private List<TrustAwareUAVRouter> collectTrustRouters(List<DTNHost> hosts) {
		List<TrustAwareUAVRouter> routers = new ArrayList<TrustAwareUAVRouter>();

		for (DTNHost host : hosts) {
			MessageRouter router = host.getRouter();
			if (router instanceof TrustAwareUAVRouter) {
				routers.add((TrustAwareUAVRouter) router);
			}
		}

		return routers;
	}

	/**
	 * Returns the observer's current local trust weight for a neighbor.
	 *
	 * @param observer observer router
	 * @param neighborId neighbor node id
	 * @return scalar local trust weight
	 */
	private double getObserverTrustWeight(TrustAwareUAVRouter observer,
			int neighborId) {
		Double weight = observer.getLocalTrustValues().get(
				Integer.valueOf(neighborId));
		return getDouble(weight, 0.5);
	}

	/**
	 * Computes recommender reliability R_i from its current trust posture.
	 *
	 * @param router recommender router
	 * @return reliability in [0,1]
	 */
	private double computeRecommenderReliability(TrustAwareUAVRouter router) {
		Map<Integer, Double> localMap = router.getLocalTrustValues();

		if (localMap.isEmpty()) {
			return 0.5;
		}

		double sum = 0.0;
		for (Double value : localMap.values()) {
			sum += getDouble(value, 0.0);
		}
		return clamp01(sum / localMap.size());
	}

	/**
	 * Computes communication quality Q_i from outage probability.
	 *
	 * @param router router
	 * @return communication quality in [0,1]
	 */
	private double computeCommunicationQuality(TrustAwareUAVRouter router) {
		return clamp01(1.0 - router.getCurrentPint());
	}

	/**
	 * Computes a simple similarity score S_ij from region consistency.
	 *
	 * @param recommender recommender router
	 * @param target target router
	 * @return similarity in [0,1]
	 */
	private double computeSimilarity(TrustAwareUAVRouter recommender,
			TrustAwareUAVRouter target) {
		return recommender.getCurrentRegion().equalsIgnoreCase(
				target.getCurrentRegion()) ? 1.0 : 0.5;
	}

	/**
	 * Computes a stability score for leader election from the router's trust
	 * vectors.
	 *
	 * @param router candidate router
	 * @return stability in [0,1]
	 */
	private double computeStability(TrustAwareUAVRouter router) {
		Map<Integer, TrustVector> trustMap = router.getTrustVectors();

		if (trustMap.isEmpty()) {
			return 0.5;
		}

		double sum = 0.0;
		for (TrustVector trust : trustMap.values()) {
			sum += trust.C;
		}
		return clamp01(sum / trustMap.size());
	}

	/**
	 * Returns whether a router is currently cross-domain.
	 *
	 * @param router router
	 * @return true if the router moved away from its original region
	 */
	private boolean isCrossDomain(TrustAwareUAVRouter router) {
		return !router.getCurrentRegion().equalsIgnoreCase(
				router.getOriginalRegion());
	}

	/**
	 * Returns whether a router is eligible to join leader election.
	 * Nodes below the global malicious threshold or still in the recent-arrival
	 * cooldown after entering a new region are excluded.
	 *
	 * @param router candidate router
	 * @param globalTrust candidate global trust
	 * @return true if the node may participate in leader election
	 */
	private boolean isLeaderEligible(TrustAwareUAVRouter router,
			double globalTrust) {
		if (clamp01(globalTrust) < this.globalMaliciousThreshold) {
			return false;
		}

		return !hasRecentlyEnteredNewRegion(router);
	}

	/**
	 * Returns whether a node is still in cooldown after changing region.
	 *
	 * @param router router
	 * @return true if the node recently entered a new region
	 */
	private boolean hasRecentlyEnteredNewRegion(TrustAwareUAVRouter router) {
		double changeTime = router.getLastRegionChangeTime();

		if (changeTime < 0.0) {
			return false;
		}

		return getCurrentTime() - changeTime < this.regionLeaderCooldown;
	}

	/**
	 * Returns current simulation time.
	 *
	 * @return current simulation time
	 */
	private double getCurrentTime() {
		return core.SimClock.getTime();
	}

	/**
	 * Returns a safe double value.
	 *
	 * @param value boxed value
	 * @param defaultValue fallback value
	 * @return unboxed value or fallback
	 */
	private double getDouble(Double value, double defaultValue) {
		return value != null ? value.doubleValue() : defaultValue;
	}

	/**
	 * Clamps a metric to [0,1].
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
}
