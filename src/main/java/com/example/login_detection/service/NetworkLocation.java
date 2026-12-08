package com.example.login_detection.service;

/**
 * Where a login came from, as far as the IP address tells. Latitude and longitude are a city-level estimate
 * (null for private networks). country is an ISO 3166-1 alpha-2 code.
 */
public record NetworkLocation(String country, String place, Double latitude, Double longitude, Kind kind) {

    public enum Kind {
        RESIDENTIAL("가정·회사 인터넷"),
        MOBILE("모바일 통신망"),
        HOSTING("클라우드 서버"),
        VPN("VPN·프록시"),
        PRIVATE("내부망");

        private final String label;

        Kind(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }

        /** Networks that hide where the person really is. */
        public boolean anonymizing() {
            return this == HOSTING || this == VPN;
        }
    }

    public boolean located() {
        return kind != Kind.PRIVATE && country != null && latitude != null && longitude != null;
    }

    /** Great-circle distance in kilometres (haversine, mean Earth radius). */
    public double distanceKm(NetworkLocation other) {
        double lat1 = Math.toRadians(latitude), lat2 = Math.toRadians(other.latitude);
        double dLat = lat2 - lat1, dLon = Math.toRadians(other.longitude - longitude);
        double a = Math.sin(dLat / 2) * Math.sin(dLat / 2)
                + Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
        return 2 * 6371.0088 * Math.asin(Math.min(1, Math.sqrt(a)));
    }
}
