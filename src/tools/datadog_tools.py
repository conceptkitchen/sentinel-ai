"""Datadog integration tools for the Analyst agent.

Provides real Datadog API access for log querying, metrics,
and monitor management.
"""
import json
import os


def _get_dd_client():
    """Initialize Datadog API client."""
    from datadog_api_client import Configuration, ApiClient
    config = Configuration()
    config.api_key["apiKeyAuth"] = os.getenv("DD_API_KEY", "")
    config.api_key["appKeyAuth"] = os.getenv("DD_APP_KEY", "")
    config.server_variables["site"] = os.getenv("DD_SITE", "datadoghq.com")
    return config


def query_logs(query: str, time_range: str = "1h", limit: int = 50) -> str:
    """Query Datadog logs for security events.

    Args:
        query: Datadog log query string (e.g., 'source:auth status:error').
        time_range: Time range to search (e.g., '15m', '1h', '24h').
        limit: Maximum number of log entries to return.

    Returns:
        Log query results as JSON.
    """
    try:
        from datadog_api_client import ApiClient
        from datadog_api_client.v2.api.logs_api import LogsApi
        from datadog_api_client.v2.model.logs_list_request import LogsListRequest
        from datadog_api_client.v2.model.logs_list_request_page import LogsListRequestPage
        from datadog_api_client.v2.model.logs_query_filter import LogsQueryFilter
        from datadog_api_client.v2.model.logs_sort import LogsSort

        config = _get_dd_client()
        with ApiClient(config) as api_client:
            api = LogsApi(api_client)
            body = LogsListRequest(
                filter=LogsQueryFilter(
                    query=query,
                    _from=f"now-{time_range}",
                    to="now",
                ),
                sort=LogsSort.TIMESTAMP_DESCENDING,
                page=LogsListRequestPage(limit=limit),
            )
            response = api.list_logs(body=body)

            logs = []
            if response.data:
                for log in response.data:
                    logs.append({
                        "id": log.id,
                        "timestamp": str(log.attributes.timestamp) if log.attributes else None,
                        "message": log.attributes.message if log.attributes else None,
                        "status": log.attributes.status if log.attributes else None,
                        "service": log.attributes.service if log.attributes else None,
                    })

            return json.dumps({
                "query": query,
                "time_range": time_range,
                "total_results": len(logs),
                "logs": logs,
            }, indent=2, default=str)

    except ImportError:
        return json.dumps({"error": "Datadog client not installed. Run: pip install datadog-api-client"})
    except Exception as e:
        return json.dumps({"error": f"Datadog query failed: {str(e)}", "query": query})


def query_metrics(metric: str, time_range: str = "1h") -> str:
    """Query Datadog metrics for security monitoring.

    Args:
        metric: Metric name (e.g., 'system.cpu.user', 'aws.ec2.network_in').
        time_range: Time range for the query.

    Returns:
        Metric data as JSON.
    """
    try:
        from datadog_api_client import ApiClient
        from datadog_api_client.v1.api.metrics_api import MetricsApi
        import time

        time_map = {"15m": 900, "1h": 3600, "24h": 86400, "7d": 604800}
        seconds = time_map.get(time_range, 3600)
        now = int(time.time())

        config = _get_dd_client()
        with ApiClient(config) as api_client:
            api = MetricsApi(api_client)
            response = api.query_metrics(
                _from=now - seconds,
                to=now,
                query=f"avg:{metric}{{*}}",
            )

            series_data = []
            if response.series:
                for s in response.series:
                    series_data.append({
                        "metric": s.metric,
                        "points": len(s.pointlist) if s.pointlist else 0,
                        "avg": sum(p[1] for p in s.pointlist) / len(s.pointlist) if s.pointlist else 0,
                    })

            return json.dumps({
                "metric": metric,
                "time_range": time_range,
                "series": series_data,
            }, indent=2, default=str)

    except Exception as e:
        return json.dumps({"error": f"Metrics query failed: {str(e)}", "metric": metric})


def list_monitors(tag: str = "security") -> str:
    """List Datadog monitors filtered by tag.

    Args:
        tag: Tag to filter monitors (default: 'security').

    Returns:
        List of monitors with their current status.
    """
    try:
        from datadog_api_client import ApiClient
        from datadog_api_client.v1.api.monitors_api import MonitorsApi

        config = _get_dd_client()
        with ApiClient(config) as api_client:
            api = MonitorsApi(api_client)
            response = api.list_monitors(
                monitor_tags=tag,
            )

            monitors = []
            for m in response:
                monitors.append({
                    "id": m.id,
                    "name": m.name,
                    "type": m.type.value if m.type else None,
                    "status": m.overall_state.value if m.overall_state else None,
                    "message": m.message,
                })

            return json.dumps({
                "tag": tag,
                "total_monitors": len(monitors),
                "monitors": monitors,
            }, indent=2, default=str)

    except Exception as e:
        return json.dumps({"error": f"Monitor list failed: {str(e)}", "tag": tag})
