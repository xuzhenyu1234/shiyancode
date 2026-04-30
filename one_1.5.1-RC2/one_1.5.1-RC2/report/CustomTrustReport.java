package report;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.lang.reflect.Method;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import core.DTNHost;
import core.Settings;
import core.SimError;
import core.SimScenario;
import core.UpdateListener;
import routing.MessageRouter;
import routing.trust.TrustVector;

/**
 * CSV report for per-cycle trust state and leader history.
 * <p>
 * This report is compatible with ONE's standard report loading mechanism:
 * configure it as a report class and register it as an {@link UpdateListener}.
 * <p>
 * The report expects the custom router used in the trust experiment to expose
 * trust-related state through getter methods. To avoid coupling this report to
 * a not-yet-final router implementation, the getters are resolved via
 * reflection. The following method names are recognized if present on a
 * router:
 * <pre>
 * Map<Integer, TrustVector> getTrustVectors() / getLocalTrustVectors()
 * Map<Integer, Double> getLocalTrustValues() / getLocalTrustMap()
 * Map<Integer, Double> getGlobalTrustValues() / getGlobalTrustMap()
 * boolean isMalicious()
 * boolean isLeader()
 * String getCurrentRegion()
 * Object getAttackType()
 * int getSelectedLeaderId() / getCurrentLeaderId()
 * double getSelectedLeaderTrust() / getCurrentLeaderTrust()
 * boolean isLeaderChanged() / hasLeaderChanged()
 * boolean isSelectedLeaderMalicious() / isCurrentLeaderMalicious()
 * </pre>
 */
public class CustomTrustReport extends Report implements UpdateListener {
	/** Optional secondary output path for leader history CSV. */
	public static final String LEADER_HISTORY_OUTPUT_S = "leaderHistoryOutput";

	private static final String MAIN_HEADER =
			"time,nodeId,targetId,T,E,C,D,LT,T_global,isMalicious," +
			"isLeader,currentRegion,attackType";
	private static final String LEADER_HEADER =
			"time,leaderId,leaderTrust,leaderChanged,isLeaderMalicious";

	private PrintWriter leaderOut;
	private String leaderHistoryFileName;
	private double lastLeaderHistoryTime;

	/**
	 * Constructor.
	 */
	public CustomTrustReport() {
		this.lastLeaderHistoryTime = Double.NaN;
		init();
	}

	@Override
	protected void init() {
		super.init();
		boolean newLeaderHistoryFile = initLeaderHistoryWriter();
		write(MAIN_HEADER);
		if (this.leaderOut != null && newLeaderHistoryFile) {
			this.leaderOut.println(LEADER_HEADER);
		}
	}

	/**
	 * Writes one trust snapshot for every host on every simulation cycle.
	 *
	 * @param hosts all hosts in the world
	 */
	public void updated(List<DTNHost> hosts) {
		double simTime = getSimTime();

		if (isWarmup()) {
			return;
		}

		newEvent();

		for (DTNHost host : hosts) {
			writeTrustRowsForHost(host, simTime);
		}

		writeLeaderHistory(hosts, simTime);
	}

	@Override
	public void done() {
		if (this.leaderOut != null) {
			this.leaderOut.close();
			this.leaderOut = null;
		}
		super.done();
	}

	/**
	 * Writes all target trust rows for one host.
	 *
	 * @param host host to inspect
	 * @param simTime current simulation time
	 */
	private void writeTrustRowsForHost(DTNHost host, double simTime) {
		MessageRouter router = host.getRouter();
		Map<Integer, TrustVector> trustVectors =
				getIntegerKeyMap(router, "getTrustVectors",
						"getLocalTrustVectors", "getTrustTable");
		Map<Integer, Double> localTrustMap =
				getIntegerKeyMap(router, "getLocalTrustValues",
						"getLocalTrustMap");
		Map<Integer, Double> globalTrustMap =
				getIntegerKeyMap(router, "getGlobalTrustValues",
						"getGlobalTrustMap");
		boolean isMalicious = getBoolean(router, false,
				"isMalicious", "isMaliciousNode");
		boolean isLeader = getBoolean(router, false,
				"isLeader", "getIsLeader");
		String currentRegion = getString(router, "",
				"getCurrentRegion", "getRegion");
		String attackType = getString(router, "",
				"getAttackType", "getNodeAttackType");
		Set<Integer> targetIds = new LinkedHashSet<Integer>();

		if (trustVectors != null) {
			targetIds.addAll(trustVectors.keySet());
		}
		if (localTrustMap != null) {
			targetIds.addAll(localTrustMap.keySet());
		}

		for (Integer targetId : targetIds) {
			TrustVector trust = trustVectors != null ? trustVectors.get(targetId)
					: null;
			Double localTrust = localTrustMap != null ?
					localTrustMap.get(targetId) : null;
			Double globalTrust = globalTrustMap != null ?
					globalTrustMap.get(targetId) : null;

			write(csv(
					format(simTime),
					Integer.toString(host.getAddress()),
					Integer.toString(targetId.intValue()),
					formatTrustComponent(trust != null ? trust.T : null),
					formatTrustComponent(trust != null ? trust.E : null),
					formatTrustComponent(trust != null ? trust.C : null),
					formatTrustComponent(trust != null ? trust.D : null),
					formatTrustComponent(localTrust),
					formatTrustComponent(globalTrust),
					Boolean.toString(isMalicious),
					Boolean.toString(isLeader),
					escapeCsv(currentRegion),
					escapeCsv(attackType)));
		}
	}

	/**
	 * Writes leader history once per simulation time step if leader state is
	 * available from at least one router.
	 *
	 * @param hosts all hosts
	 * @param simTime current simulation time
	 */
	private void writeLeaderHistory(List<DTNHost> hosts, double simTime) {
		if (this.leaderOut == null || simTime == this.lastLeaderHistoryTime) {
			return;
		}

		for (DTNHost host : hosts) {
			MessageRouter router = host.getRouter();
			Integer leaderId = getInteger(router, null,
					"getSelectedLeaderId", "getCurrentLeaderId",
					"getLeaderId");
			Double leaderTrust = getDouble(router, null,
					"getSelectedLeaderTrust", "getCurrentLeaderTrust",
					"getLeaderTrust");
			Boolean leaderChanged = getBooleanObject(router, null,
					"isLeaderChanged", "hasLeaderChanged");
			Boolean leaderMalicious = getBooleanObject(router, null,
					"isSelectedLeaderMalicious",
					"isCurrentLeaderMalicious",
					"isLeaderMalicious");

			if (leaderId == null && leaderTrust == null &&
					leaderChanged == null && leaderMalicious == null) {
				continue;
			}

			this.leaderOut.println(csv(
					format(simTime),
					leaderId != null ? leaderId.toString() : "",
					formatTrustComponent(leaderTrust),
					leaderChanged != null ? leaderChanged.toString() : "",
					leaderMalicious != null ? leaderMalicious.toString() : ""));
			this.lastLeaderHistoryTime = simTime;
			return;
		}
	}

	/**
	 * Initializes the secondary writer for leader history CSV.
	 */
	private boolean initLeaderHistoryWriter() {
		Settings settings = getSettings();
		File leaderFile;
		boolean append;

		if (settings.contains(LEADER_HISTORY_OUTPUT_S)) {
			this.leaderHistoryFileName = settings.valueFillString(
					settings.getSetting(LEADER_HISTORY_OUTPUT_S));
		}
		else {
			Settings rootSettings = new Settings();
			String outDir = rootSettings.getSetting(REPORTDIR_SETTING);
			if (!outDir.endsWith("/")) {
				outDir += "/";
			}
			this.leaderHistoryFileName = outDir + getScenarioName() +
					"_leader_history.csv";
		}

		ensureParentExists(this.leaderHistoryFileName);
		leaderFile = new File(this.leaderHistoryFileName);
		append = leaderFile.exists() && leaderFile.length() > 0;

		try {
			this.leaderOut = new PrintWriter(
					new FileWriter(this.leaderHistoryFileName, append));
		}
		catch (IOException e) {
			throw new SimError("Couldn't open file '" +
					this.leaderHistoryFileName +
					"' for leader history output\n" + e.getMessage(), e);
		}
		return !append;
	}

	/**
	 * Ensures the output directory for a file exists.
	 *
	 * @param fileName output file path
	 */
	private void ensureParentExists(String fileName) {
		File outFile = new File(fileName);
		File parent = outFile.getParentFile();

		if (parent != null && !parent.exists() && !parent.mkdirs()) {
			throw new SimError("Couldn't create report directory '" +
					parent.getAbsolutePath() + "'");
		}
	}

	/**
	 * Formats a trust or score component for CSV output.
	 *
	 * @param value numeric value
	 * @return formatted string or NaN if unavailable
	 */
	private String formatTrustComponent(Double value) {
		if (value == null) {
			return NAN;
		}
		return format(value.doubleValue());
	}

	/**
	 * Builds a CSV row from already stringified columns.
	 *
	 * @param columns row columns
	 * @return CSV row
	 */
	private String csv(String... columns) {
		StringBuilder builder = new StringBuilder();

		for (int i = 0; i < columns.length; i++) {
			if (i > 0) {
				builder.append(',');
			}
			builder.append(columns[i] != null ? columns[i] : "");
		}
		return builder.toString();
	}

	/**
	 * Escapes a CSV string value if needed.
	 *
	 * @param value raw string value
	 * @return escaped CSV-safe value
	 */
	private String escapeCsv(String value) {
		if (value == null) {
			return "";
		}
		if (value.indexOf(',') >= 0 || value.indexOf('"') >= 0) {
			return "\"" + value.replace("\"", "\"\"") + "\"";
		}
		return value;
	}

	/**
	 * Reads a boolean-valued getter via reflection.
	 *
	 * @param target target object
	 * @param defaultValue fallback value
	 * @param methodNames candidate getter names
	 * @return resolved boolean or fallback
	 */
	private boolean getBoolean(Object target, boolean defaultValue,
			String... methodNames) {
		Boolean value = getBooleanObject(target, null, methodNames);
		return value != null ? value.booleanValue() : defaultValue;
	}

	/**
	 * Reads a boolean-valued getter via reflection.
	 *
	 * @param target target object
	 * @param defaultValue fallback value
	 * @param methodNames candidate getter names
	 * @return resolved boolean or fallback
	 */
	private Boolean getBooleanObject(Object target, Boolean defaultValue,
			String... methodNames) {
		Object value = invokeFirst(target, methodNames);
		if (value instanceof Boolean) {
			return (Boolean) value;
		}
		return defaultValue;
	}

	/**
	 * Reads a string-valued getter via reflection.
	 *
	 * @param target target object
	 * @param defaultValue fallback value
	 * @param methodNames candidate getter names
	 * @return resolved string or fallback
	 */
	private String getString(Object target, String defaultValue,
			String... methodNames) {
		Object value = invokeFirst(target, methodNames);
		return value != null ? value.toString() : defaultValue;
	}

	/**
	 * Reads an integer-valued getter via reflection.
	 *
	 * @param target target object
	 * @param defaultValue fallback value
	 * @param methodNames candidate getter names
	 * @return resolved integer or fallback
	 */
	private Integer getInteger(Object target, Integer defaultValue,
			String... methodNames) {
		Object value = invokeFirst(target, methodNames);
		if (value instanceof Number) {
			return Integer.valueOf(((Number) value).intValue());
		}
		return defaultValue;
	}

	/**
	 * Reads a double-valued getter via reflection.
	 *
	 * @param target target object
	 * @param defaultValue fallback value
	 * @param methodNames candidate getter names
	 * @return resolved double or fallback
	 */
	private Double getDouble(Object target, Double defaultValue,
			String... methodNames) {
		Object value = invokeFirst(target, methodNames);
		if (value instanceof Number) {
			return Double.valueOf(((Number) value).doubleValue());
		}
		return defaultValue;
	}

	/**
	 * Reads a map with Integer keys via reflection.
	 *
	 * @param target target object
	 * @param methodNames candidate getter names
	 * @return reflected map or null
	 */
	@SuppressWarnings("unchecked")
	private <T> Map<Integer, T> getIntegerKeyMap(Object target,
			String... methodNames) {
		Object value = invokeFirst(target, methodNames);
		if (value instanceof Map) {
			return (Map<Integer, T>) value;
		}
		return null;
	}

	/**
	 * Invokes the first no-argument method that exists on the target.
	 *
	 * @param target target object
	 * @param methodNames candidate getter names
	 * @return method result, or null if none matched
	 */
	private Object invokeFirst(Object target, String... methodNames) {
		if (target == null) {
			return null;
		}

		for (String methodName : methodNames) {
			try {
				Method method = target.getClass().getMethod(methodName);
				return method.invoke(target);
			}
			catch (Exception e) {
				/* Try the next candidate getter name */
			}
		}
		return null;
	}
}
