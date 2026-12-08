package com.example.login_detection.service;

import com.example.login_detection.service.NetworkLocation.Kind;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Looks up where a login came from.
 *
 * The bundled table (network/ip-locations.csv) only maps the documentation ranges of RFC 5737 / RFC 3849 to demo
 * places: it is a stand-in, not geolocation data. A deployment points login.network.table at a CSV in the same
 * format exported from a real IP geolocation database (city coordinates plus a hosting/VPN flag).
 *
 * With login.network.simulation=true (demo only, never in production) the browser may pick one of the
 * {@link #PRESETS} with the {@value #SIMULATION_HEADER} header, so the demo can log in "from Tokyo" on localhost.
 */
@Component
public class NetworkLocator {
    public static final String SIMULATION_HEADER = "X-Simulated-Location";
    private static final Logger log = LoggerFactory.getLogger(NetworkLocator.class);

    public static final Map<String, NetworkLocation> PRESETS = presets();

    private final boolean simulation;
    private final List<Range> ranges;

    public NetworkLocator(
            @Value("${login.network.simulation:false}") boolean simulation,
            @Value("${login.network.table:}") String table
    ) {
        this.simulation = simulation;
        this.ranges = load(table);
        if (simulation) {
            log.warn("접속 위치 시연 모드가 켜져 있습니다. 브라우저가 위치를 고를 수 있으니 운영 환경에서는 끄세요.");
        }
    }

    public boolean simulationEnabled() {
        return simulation;
    }

    /** The login's network, or null when nothing is known about the address. */
    public NetworkLocation locate(HttpServletRequest request) {
        if (simulation) {
            NetworkLocation preset = PRESETS.get(String.valueOf(request.getHeader(SIMULATION_HEADER)));
            if (preset != null) return preset;
        }
        return locate(request.getRemoteAddr());
    }

    public NetworkLocation locate(String address) {
        InetAddress ip = parse(address);
        if (ip == null) return null;
        if (ip.isLoopbackAddress() || ip.isSiteLocalAddress() || ip.isLinkLocalAddress() || ip.isAnyLocalAddress()
                || uniqueLocal(ip)) {
            return new NetworkLocation(null, "내부망", null, null, Kind.PRIVATE);
        }
        BigInteger value = new BigInteger(1, ip.getAddress());
        for (Range range : ranges) {
            if (range.contains(ip.getAddress().length, value)) return range.location();
        }
        return null;
    }

    private static boolean uniqueLocal(InetAddress ip) {
        byte[] bytes = ip.getAddress();
        return bytes.length == 16 && (bytes[0] & 0xfe) == 0xfc;
    }

    /** Accepts literal IPv4/IPv6 addresses only, so a lookup never triggers DNS. */
    private static InetAddress parse(String address) {
        if (address == null || address.isBlank() || !address.matches("[0-9A-Fa-f:.%]+")) return null;
        try {
            return InetAddress.getByName(address.contains("%") ? address.substring(0, address.indexOf('%')) : address);
        } catch (UnknownHostException exception) {
            return null;
        }
    }

    private static List<Range> load(String table) {
        try (InputStream input = table.isBlank()
                ? new ClassPathResource("network/ip-locations.csv").getInputStream()
                : Files.newInputStream(Path.of(table))) {
            var ranges = new ArrayList<Range>();
            for (String line : new String(input.readAllBytes(), StandardCharsets.UTF_8).split("\\R")) {
                if (line.isBlank() || line.startsWith("#")) continue;
                String[] cells = line.split(",", -1);
                if (cells.length != 6) throw new IllegalStateException("IP 위치 표 형식 오류: " + line);
                ranges.add(Range.of(cells[0].trim(), new NetworkLocation(cells[1].trim(), cells[2].trim(),
                        Double.valueOf(cells[3].trim()), Double.valueOf(cells[4].trim()),
                        Kind.valueOf(cells[5].trim()))));
            }
            return List.copyOf(ranges);
        } catch (IOException exception) {
            throw new IllegalStateException("IP 위치 표를 읽을 수 없습니다.", exception);
        }
    }

    private record Range(int length, BigInteger first, BigInteger last, NetworkLocation location) {
        static Range of(String cidr, NetworkLocation location) {
            String[] parts = cidr.split("/");
            InetAddress base = parse(parts[0]);
            if (base == null || parts.length != 2) throw new IllegalStateException("잘못된 CIDR: " + cidr);
            int bits = base.getAddress().length * 8;
            int prefix = Integer.parseInt(parts[1]);
            BigInteger hostMask = BigInteger.ONE.shiftLeft(bits - prefix).subtract(BigInteger.ONE);
            BigInteger first = new BigInteger(1, base.getAddress()).andNot(hostMask);
            return new Range(base.getAddress().length, first, first.or(hostMask), location);
        }

        boolean contains(int addressLength, BigInteger value) {
            return addressLength == length && value.compareTo(first) >= 0 && value.compareTo(last) <= 0;
        }
    }

    private static Map<String, NetworkLocation> presets() {
        var presets = new LinkedHashMap<String, NetworkLocation>();
        presets.put("seoul-home", new NetworkLocation("KR", "서울", 37.5665, 126.9780, Kind.RESIDENTIAL));
        presets.put("seoul-mobile", new NetworkLocation("KR", "서울", 37.5665, 126.9780, Kind.MOBILE));
        presets.put("busan", new NetworkLocation("KR", "부산", 35.1796, 129.0756, Kind.RESIDENTIAL));
        presets.put("tokyo", new NetworkLocation("JP", "도쿄", 35.6762, 139.6503, Kind.RESIDENTIAL));
        presets.put("virginia-cloud", new NetworkLocation("US", "미국 버지니아", 39.0438, -77.4874, Kind.HOSTING));
        presets.put("amsterdam-vpn", new NetworkLocation("NL", "암스테르담", 52.3676, 4.9041, Kind.VPN));
        return java.util.Collections.unmodifiableMap(presets);
    }
}
