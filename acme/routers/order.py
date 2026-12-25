"""Router for ACME order operations."""
import ipaddress
import secrets
from datetime import timezone, datetime
from typing import Any
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter
from starlette.responses import JSONResponse, Response
from vism_lib.data.exchange import DataExchangeCSRMessage
from vism_lib.util import absolute_url, is_valid_subnet, is_valid_ip
from acme.errors import ACMEProblemResponse
from acme.config import acme_logger
from acme.db.authz import (
    ChallengeEntity,
    AuthzEntity,
    AuthzStatus,
    ChallengeStatus
)
from acme.db.order import OrderEntity, OrderStatus
from acme.acme import VismACMEController
from acme.routers import AcmeRequest


class OrderRouter:
    """Router for handling ACME order endpoints."""

    def __init__(self, controller: VismACMEController):
        self.controller: VismACMEController = controller

        self.router = APIRouter()
        self.router.post("/new-order")(self.new_order)
        self.router.post("/profile/{profile_name}/new-order")(self.new_order)
        self.router.post("/orders/{account_kid}")(self.account_orders)
        self.router.post("/order/{order_id}")(self.order)
        self.router.post("/order/{order_id}/finalize")(self.order_finalize)
        self.router.post("/order/{order_id}/certificate")(
            self.order_certificate
        )

    async def order_certificate(self, request: AcmeRequest, order_id: str):
        """Retrieve the certificate for a completed order."""
        acme_logger.info(
            "Received request to get order %s certificate.", order_id
        )
        order = await self._validate_order_request(order_id, request)
        if order.status != OrderStatus.VALID:
            raise ACMEProblemResponse(
                error_type="orderNotReady",
                title="Order is not ready.",
                status_code=403
            )

        ca_profile = self.controller.config.get_profile_by_name(str(order.profile_name))
        chain = order.crt_pem

        if not ca_profile.include_root_in_chain:
            certificates = x509.load_pem_x509_certificates(str(chain).encode("utf-8"))
            true_chain_certs = [cert for cert in certificates if cert.issuer != cert.subject]
            true_chain = b"".join(
                cert.public_bytes(serialization.Encoding.PEM)
                for cert in true_chain_certs
            ).decode("utf-8")
        else:
            true_chain = chain

        return Response(
            content=true_chain,
            headers={
                "Content-Type": "application/pem-certificate-chain",
                "Replay-Nonce": self.controller.database.new_nonce(request.state.account).nonce,
            },
            status_code=200,
            media_type="application/pem-certificate-chain",
        )

    async def order_finalize(self, request: AcmeRequest, order_id: str):
        """Finalize an order by submitting a CSR."""
        acme_logger.info("Received request to finalize order %s.", order_id)
        order = await self._validate_order_request(order_id, request)
        order_authz_entities = self.controller.database.get_authz_by_order_id(order_id)

        if order.status in [OrderStatus.INVALID, OrderStatus.EXPIRED]:
            raise ACMEProblemResponse(
                error_type="orderNotReady",
                title="Order is invalid or expired.",
                status_code=403
            )

        if order.status not in [OrderStatus.PROCESSING, OrderStatus.READY]:
            raise ACMEProblemResponse(
                error_type="orderNotReady",
                title="Order is not ready for finalization.",
                status_code=403
            )

        if not request.state.jws_envelope.payload or not request.state.jws_envelope.payload.csr:
            raise ACMEProblemResponse(
                error_type="malformed",
                title="CSR is required for finalization.",
                detail="CSR is required for finalization.",
                status_code=400
            )

        if order.status != OrderStatus.PROCESSING:
            csr_der_b64 = request.state.jws_envelope.payload.csr
            domains = [str(authz.identifier_value) for authz in order_authz_entities]

            profile = self.controller.config.get_profile_by_name(str(order.profile_name))
            csr = profile.validate_csr(csr_der_b64, domains)
            csr_pem = csr.public_bytes(serialization.Encoding.PEM)

            order.csr_pem = csr_pem.decode("utf-8")
            order.status = OrderStatus.PROCESSING
            order = self.controller.database.save_to_db(order)

            acme_logger.info("Validated order %s finalization. Sending CSR to RabbitMQ.", order_id)

            rabbitmq_message = DataExchangeCSRMessage(
                csr_pem=csr_pem.decode("utf-8"),
                ca_name=profile.ca,
                days=profile.days,
                module_args=profile.module_args,
                order_id=order_id,
                profile_name=profile.name,
            )

            try:
                await self.controller.data_exchange_module.send_message(rabbitmq_message)
                acme_logger.info("Sent CSR to RabbitMQ.")

                order.status = OrderStatus.PROCESSING
                order = self.controller.database.save_to_db(order)

            except Exception as exc:
                acme_logger.error("Failed to send CSR to RabbitMQ: %s", exc)
                raise ACMEProblemResponse(
                    error_type="serverInternal",
                    title="Internal error.",
                    status_code=500
                ) from exc

        return await self._order_json_response(
            order, order_authz_entities, request, 200
        )

    async def order(self, request: AcmeRequest, order_id: str):
        """Get the status of an order."""
        acme_logger.info("Received request to get order %s.", order_id)
        order = await self._validate_order_request(order_id, request)
        order_authz_entities = self.controller.database.get_authz_by_order_id(order_id)

        return await self._order_json_response(
            order, order_authz_entities, request, 200
        )

    async def _validate_order_request(
            self,
            order_id: str,
            request: AcmeRequest
    ) -> OrderEntity | None:
        """Validate that an order exists and belongs to the account."""
        order = self.controller.database.get_order_by_id(order_id)
        if not order:
            raise ACMEProblemResponse(
                error_type="malformed",
                title="Invalid order ID.",
                detail="Invalid order ID.",
                status_code=404
            )

        if order.account.id != request.state.account.id:
            raise ACMEProblemResponse(
                error_type="unauthorized",
                title="Account is not authorized to access this order.",
                status_code=403
            )

        if order.status in [OrderStatus.VALID, OrderStatus.INVALID]:
            return order

        # Check if the order has expired
        order_expired = datetime.now(tz=timezone.utc) > order.expires
        if order_expired:
            order.status = OrderStatus.EXPIRED
            order = self.controller.database.save_to_db(order)

        if order.status == OrderStatus.EXPIRED:
            raise ACMEProblemResponse(
                error_type="orderNotReady",
                title="Order has expired.",
            )

        # Check if the order should be promoted to ready
        # This isn't exactly needed but a good failsafe if a validator fails to mark an order as ready
        if order.status == OrderStatus.PENDING:
            order_authz_entities = self.controller.database.get_authz_by_order_id(order_id)
            order_ready = all(authz.status == AuthzStatus.VALID for authz in order_authz_entities)
            if order_ready:
                acme_logger.info("Order %s is ready.", order_id)
                order.status = OrderStatus.READY
                order = self.controller.database.save_to_db(order)

        return order

    async def account_orders(self, request: AcmeRequest, account_kid: str):
        """Get all orders for an account."""
        if account_kid != request.state.account.kid:
            raise ACMEProblemResponse(
                error_type="unauthorized",
                title="Account is not authorized.",
                status_code=403
            )

        account_orders = self.controller.database.get_orders_by_account_kid(
            account_kid
        )
        return JSONResponse(
            content={
                "orders": [
                    absolute_url(request, f"/order/{order.id}")
                    for order in account_orders
                ]
            },
            status_code=200,
            headers={
                "Content-Type": "application/json",
                "Replay-Nonce": self.controller.database.new_nonce(request.state.account).nonce,
            }
        )

    def get_client_ip(self, request: AcmeRequest) -> str:
        x_forwarded_for = request.headers.get("X-Forwarded-For", "")

        if len(x_forwarded_for.split(",")) != 1:
            raise ACMEProblemResponse(
                error_type="malformed",
                title="Invalid X-Forwarded-For.",
                detail="X-Forwarded-For should contain only 1 IP.",
                status_code=400
            )

        if x_forwarded_for:
            subnets = [ipaddress.ip_network(subnet, strict=False) for subnet in self.controller.config.trusted_proxies if is_valid_subnet(subnet)]
            host_in_subnets = any(ipaddress.ip_address(request.client.host) in subnet for subnet in subnets)

            if host_in_subnets:
                forwarded_ip = x_forwarded_for.split(",")[0].strip()
                if not is_valid_ip(forwarded_ip):
                    raise ACMEProblemResponse(
                        error_type="malformed",
                        title="Invalid X-Forwarded-For.",
                        detail="X-Forwarded-For contains invalid IP.",
                        status_code=400
                    )
                else:
                    return forwarded_ip


        return request.client.host

    async def new_order(self, request: AcmeRequest, profile_name: str | None = None):
        """Create a new order."""
        acme_logger.info("Received request to create new order.")
        profile = self.controller.config.get_profile_by_name(
            request.state.jws_envelope.payload.profile or profile_name
        )

        errors = []
        client_ip = self.get_client_ip(request)
        pre_validated = {}
        for identifier in request.state.jws_envelope.payload.identifiers:
            try:
                pre_validated[identifier] = await profile.validate_client(client_ip, identifier.value)
            except ACMEProblemResponse as exc:
                errors.append(exc)

        if errors:
            raise ACMEProblemResponse(
                error_type="malformed",
                title="One or more identifiers are invalid.",
                detail="One or more identifiers are invalid.",
                subproblems=errors
            )

        order = OrderEntity(
            account=request.state.account,
            status=OrderStatus.PENDING,
            profile_name=profile.name,
            not_before=request.state.jws_envelope.payload.not_before,
            not_after=request.state.jws_envelope.payload.not_after
        )

        acme_logger.debug("Order created: %s", order)

        order = self.controller.database.save_to_db(order)

        authz_entities = []
        for identifier in request.state.jws_envelope.payload.identifiers:
            authz_status = AuthzStatus.PENDING if not pre_validated[identifier] else AuthzStatus.VALID
            authz_entity = AuthzEntity(
                identifier_type=identifier.type,
                identifier_value=identifier.value,
                status=authz_status,
                wildcard=False,
                order=order,
            )
            authz_entity = self.controller.database.save_to_db(authz_entity)
            authz_entities.append(authz_entity)

            for challenge_type in profile.allowed_challenge_types:
                token = secrets.token_urlsafe(32)
                key_authorization = (
                    token + "." + request.state.account.jwk.thumbprint()
                )
                challenge_status = ChallengeStatus.PENDING if not pre_validated[identifier] else ChallengeStatus.VALID
                challenge = ChallengeEntity(
                    type=challenge_type,
                    status=challenge_status,
                    key_authorization=key_authorization,
                    authz=authz_entity,
                )
                self.controller.database.save_to_db(challenge)

        return await self._order_json_response(
            order, authz_entities, request, 201
        )

    async def _order_json_response(
            self,
            order: OrderEntity,
            order_authz_entities: list[AuthzEntity],
            request: AcmeRequest,
            status_code: int
    ) -> JSONResponse:
        """Build JSON response for order endpoints."""
        response: dict[str, Any] = {
            "status": order.status,
            "profile": order.profile_name,
            "expires": order.expires.isoformat(),
            "notBefore": order.not_before,
            "notAfter": order.not_after,
            "identifiers": [
                {
                    "type": authz.identifier_type,
                    "value": authz.identifier_value
                }
                for authz in order_authz_entities
            ],
            "authorizations": [
                absolute_url(request, f"/authz/{authz.id}")
                for authz in order_authz_entities
            ],
            "finalize": absolute_url(
                request, f"/order/{order.id}/finalize"
            ),
            "certificate": (
                absolute_url(request, f"/order/{order.id}/certificate")
                if order.crt_pem else None
            )
        }

        if order.status == OrderStatus.INVALID and order.error:
            response["error"] = order.error.to_problem_dict()

        headers = {
            "Content-Type": "application/json",
            "Location": absolute_url(request, f"/order/{order.id}"),
            "Replay-Nonce": self.controller.database.new_nonce(request.state.account).nonce,
        }

        if order.status == OrderStatus.PROCESSING:
            headers["Retry-After"] = self.controller.config.retry_after_seconds

        return JSONResponse(
            content=response,
            status_code=status_code,
            headers=headers
        )
