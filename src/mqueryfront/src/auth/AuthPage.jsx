import React, { Component } from "react";
import ErrorBoundary from "../components/ErrorBoundary";
import axios from "axios";
import { isAuthEnabled } from "../utils";
import { authorizationUrl, redirectUri, takeVerifier } from "./oidc";

class AuthPage extends Component {
    constructor(props) {
        super(props);

        this.state = {
            error: null,
        };
    }

    componentDidMount() {
        // Reached from the Login link, the config is already loaded.
        if (this.props.config) {
            this.login();
        }
    }

    componentDidUpdate(prevProps) {
        if (this.props.config !== prevProps.config && this.props.config) {
            this.login();
        }
    }

    login() {
        let authEnabled = isAuthEnabled(this.props.config);
        if (!authEnabled) {
            this.setState({ error: "OIDC not configured" });
            return;
        }
        const urlParams = new URLSearchParams(window.location.search);
        const providerError = urlParams.get("error");
        if (providerError !== null) {
            // Show it rather than restart a login the provider just refused.
            this.setState({
                error: urlParams.get("error_description") ?? providerError,
            });
            return;
        }
        const code = urlParams.get("code");
        if (code === null) {
            // replace(), so Back from the provider doesn't land here and
            // bounce straight back to it.
            authorizationUrl(this.props.config, redirectUri())
                .then((url) => window.location.replace(url))
                .catch((error) => this.setState({ error: error }));
            return;
        }
        const verifier = takeVerifier(urlParams);
        if (verifier === null) {
            this.setState({
                error: "This login wasn't started here. Please log in again.",
            });
            return;
        }

        const params = new URLSearchParams();
        params.append("grant_type", "authorization_code");
        params.append("code", code);
        params.append("client_id", this.props.config["openid_client_id"]);
        params.append("redirect_uri", redirectUri());
        params.append("code_verifier", verifier);
        axios
            .post(this.props.config["openid_url"] + "/token", params)
            .then((response) => {
                this.props.login(response.data["access_token"]);
            })
            .catch((error) => {
                this.setState({ error: error });
            });
    }

    render() {
        const message = this.state.username
            ? `Logged in as ${JSON.stringify(this.state.username)}`
            : "Logging in...";
        return (
            <ErrorBoundary error={this.state.error}>
                <div className="container-fluid">
                    <h1 className="text-center mq-bottom">{message}</h1>
                </div>
            </ErrorBoundary>
        );
    }
}

export default AuthPage;
