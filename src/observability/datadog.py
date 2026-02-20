"""Datadog observability integration.

Sends custom metrics, traces, and events to Datadog
for monitoring Sentinel AI agent operations.
"""
import os
import json
import time
from functools import wraps
from typing import Callable, Any


def init_datadog():
    """Initialize Datadog integration."""
    api_key = os.getenv("DD_API_KEY")
    if not api_key:
        print("[Datadog] No API key found. Observability disabled.")
        return False

    try:
        from datadog_api_client import Configuration
        config = Configuration()
        config.api_key["apiKeyAuth"] = api_key
        config.api_key["appKeyAuth"] = os.getenv("DD_APP_KEY", "")
        config.server_variables["site"] = os.getenv("DD_SITE", "datadoghq.com")
        print("[Datadog] Observability initialized.")
        return True
    except ImportError:
        print("[Datadog] Client not installed. Run: pip install datadog-api-client")
        return False


def send_metric(metric_name: str, value: float, tags: list[str] = None):
    """Send a custom metric to Datadog."""
    try:
        from datadog_api_client import ApiClient, Configuration
        from datadog_api_client.v2.api.metrics_api import MetricsApi
        from datadog_api_client.v2.model.metric_intake_type import MetricIntakeType
        from datadog_api_client.v2.model.metric_payload import MetricPayload
        from datadog_api_client.v2.model.metric_point import MetricPoint
        from datadog_api_client.v2.model.metric_series import MetricSeries

        config = Configuration()
        config.api_key["apiKeyAuth"] = os.getenv("DD_API_KEY", "")
        config.server_variables["site"] = os.getenv("DD_SITE", "datadoghq.com")

        with ApiClient(config) as api_client:
            api = MetricsApi(api_client)
            body = MetricPayload(
                series=[
                    MetricSeries(
                        metric=f"sentinel.{metric_name}",
                        type=MetricIntakeType.GAUGE,
                        points=[MetricPoint(timestamp=int(time.time()), value=value)],
                        tags=tags or ["env:hackathon"],
                    )
                ]
            )
            api.submit_metrics(body=body)
    except Exception as e:
        print(f"[Datadog] Metric send failed: {e}")


def send_event(title: str, text: str, alert_type: str = "info", tags: list[str] = None):
    """Send a custom event to Datadog."""
    try:
        from datadog_api_client import ApiClient, Configuration
        from datadog_api_client.v1.api.events_api import EventsApi
        from datadog_api_client.v1.model.event_create_request import EventCreateRequest

        config = Configuration()
        config.api_key["apiKeyAuth"] = os.getenv("DD_API_KEY", "")
        config.server_variables["site"] = os.getenv("DD_SITE", "datadoghq.com")

        with ApiClient(config) as api_client:
            api = EventsApi(api_client)
            body = EventCreateRequest(
                title=f"[Sentinel AI] {title}",
                text=text,
                alert_type=alert_type,
                tags=tags or ["source:sentinel-ai", "env:hackathon"],
            )
            api.create_event(body=body)
    except Exception as e:
        print(f"[Datadog] Event send failed: {e}")


def track_agent_call(agent_name: str):
    """Decorator to track agent invocations in Datadog."""
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            start = time.time()
            tags = [f"agent:{agent_name}", "env:hackathon"]

            try:
                result = func(*args, **kwargs)
                duration = time.time() - start

                send_metric("agent.calls", 1, tags)
                send_metric("agent.duration", duration, tags)
                send_metric("agent.success", 1, tags)

                return result
            except Exception as e:
                duration = time.time() - start
                send_metric("agent.calls", 1, tags)
                send_metric("agent.duration", duration, tags)
                send_metric("agent.errors", 1, tags + [f"error:{type(e).__name__}"])
                send_event(
                    f"Agent Error: {agent_name}",
                    f"Error: {str(e)}",
                    alert_type="error",
                    tags=tags,
                )
                raise

        return wrapper
    return decorator
