import pydantic

from datetime import date, datetime
from app.actions.core import AuthActionConfiguration, PullActionConfiguration, InternalActionConfiguration, ExecutableActionMixin
from app.services.errors import ConfigurationNotFound
from app.services.utils import find_config_for_action, FieldWithUIOptions, UIOptions, GlobalUISchemaOptions


# The subject type Ctrack Crystal positions have always carried.
DEFAULT_SUBJECT_TYPE = "vehicle"


class AuthenticateConfig(AuthActionConfiguration, ExecutableActionMixin):
    '''
    Authentication settings for the Ctrack Crystal integration.
    '''
    subscription_key: pydantic.SecretStr = FieldWithUIOptions(
        title="Ctrack Crystal Subscription Key",
        description="A valid Ctrack Crystal API subscription key",
        ui_options=UIOptions(
            widget="password",
        ),
    )
    username: str = FieldWithUIOptions(
        title="Username",
        description="The username for the Ctrack Crystal account",
    )
    password: pydantic.SecretStr = FieldWithUIOptions(
        ...,
        title="Password",
        description="The password for the Ctrack Crystal account",
        ui_options=UIOptions(
            widget="password",
        ),
    )

    ui_global_options: GlobalUISchemaOptions = GlobalUISchemaOptions(
        order=[
            "subscription_key",
            "username",
            "password"
        ],
    )


class PullObservationsConfig(PullActionConfiguration):
    '''
    Configuration settings for fetching data from Ctrack Crystal.
    '''
    log_all_vehicle_activity: bool = FieldWithUIOptions(
        False,
        title="Log All Vehicle Request Activity",
        description="Log an activity record for every vehicle, even when no new observations are found",
    )
    subject_type: str = FieldWithUIOptions(
        DEFAULT_SUBJECT_TYPE,
        title="Subject type",
        description=(
            "The EarthRanger subject type given to vehicles seen for the first time, for example car "
            "or truck. Defaults to vehicle. Vehicles already in EarthRanger keep their type."
        ),
    )

    @pydantic.validator("subject_type", pre=True)
    def _blank_subject_type_is_the_default(cls, value):
        if isinstance(value, str):
            value = value.strip()
        return value or DEFAULT_SUBJECT_TYPE

class PullVehicleTripsConfig(InternalActionConfiguration):
    vehicle_id: str
    vehicle_serial_number: str
    vehicle_display_name: str
    filter_day: datetime
    save_vehicle_state: bool = True
    subject_type: str = DEFAULT_SUBJECT_TYPE


def get_auth_config(integration):
    # Look for auth action
    auth_config = find_config_for_action(
        configurations=integration.configurations,
        action_id="auth"
    )
    if not auth_config:
        raise ConfigurationNotFound(
            f"Authentication settings for integration {str(integration.id)} "
            f"are missing. Please fix the integration setup in the portal."
        )
    return AuthenticateConfig.parse_obj(auth_config.data)


def get_pull_config(integration):
    # Look for the login credentials, needed for any action
    pull_config = find_config_for_action(
        configurations=integration.configurations,
        action_id="pull_observations"
    )
    if not pull_config:
        raise ConfigurationNotFound(
            f"Pull Observations settings for integration {str(integration.id)} "
            f"are missing. Please fix the integration setup in the portal."
        )
    return PullObservationsConfig.parse_obj(pull_config.data)
