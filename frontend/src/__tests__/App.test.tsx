import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { LoginPage } from "../pages/LoginPage";
import { DashboardPage } from "../pages/DashboardPage";
import { SetsPage } from "../pages/SetsPage";
import { PreviewPage } from "../pages/PreviewPage";
import { AdminsPage } from "../pages/AdminsPage";
import type { GroupItem, ServerItem, SetCatalogItem } from "../types";

const sampleCatalog: SetCatalogItem[] = [
  {
    key: "staff",
    label: "Staff / Admin IPs",
    description: "Trusted operator IPv4/IPv6 addresses.",
    value_kind: "ip_or_cidr",
    example: "203.0.113.10",
    nft_sets: ["staff_ips", "staff_ipv6"],
  },
  {
    key: "public_tcp_ports",
    label: "Public TCP Ports",
    description: "TCP ports exposed publicly.",
    value_kind: "port_or_range",
    example: "443",
    nft_sets: ["public_tcp_ports"],
  },
  {
    key: "blocked",
    label: "Blocked IPs / CIDRs (Permanent)",
    description: "Permanent static IPv4/IPv6 addresses or CIDR ranges silently dropped before all other rules.",
    value_kind: "ip_or_cidr",
    example: "198.51.100.0/24 or 2001:db8:bad::/48",
    nft_sets: ["blocked_ips", "blocked_ipv6"],
  },
];

const sampleServers: ServerItem[] = [
  {
    id: 1,
    name: "web-01",
    hostname: "web-01.internal",
    group_id: 7,
    group_name: "edge-nodes",
    ssh_port: 22,
    ssh_knock_port: 2222,
    snmp_port: 161,
    enable_public_udp: false,
    enable_port_knock: true,
    enable_trap_ban: true,
    desired_revision: 2,
    sync_status: "published",
    status_label: "Published",
    last_seen_at: 1765800000,
  },
];

const sampleGroups: GroupItem[] = [
  {
    id: 7,
    name: "edge-nodes",
    description: "Edge servers",
    created_at: 1765800000,
  },
];

describe("Ironwall React Frontend", () => {
  it("renders Google SSO link and password form when both are enabled", () => {
    render(
      <LoginPage
        googleSsoEnabled={true}
        passwordAuthEnabled={true}
        onLoggedIn={vi.fn()}
      />
    );
    const ssoLink = screen.getByRole("link", { name: /sign in with google/i });
    expect(ssoLink).toHaveAttribute("href", "/auth/google/start");
    expect(screen.getByLabelText(/admin email/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /sign in with password/i })).toBeInTheDocument();
  });

  it("shows onboarding empty state when no servers exist", () => {
    render(
      <DashboardPage
        servers={[]}
        onRefresh={vi.fn()}
        onNavigate={vi.fn()}
        notify={vi.fn()}
      />
    );
    expect(screen.getByText(/no servers registered yet/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /register first server/i })).toBeInTheDocument();
  });

  it("displays Published badge and opens confirmation modal before Publish All", () => {
    render(
      <DashboardPage
        servers={sampleServers}
        onRefresh={vi.fn()}
        onNavigate={vi.fn()}
        notify={vi.fn()}
      />
    );
    expect(screen.getByText("web-01")).toBeInTheDocument();
    expect(screen.getAllByText("Published").length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole("button", { name: /publish all/i }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText(/publish revisions for entire fleet/i)).toBeInTheDocument();
  });

  it("renders Set Catalog metadata and swaps Scope selector to Group/Server names", () => {
    render(
      <SetsPage
        catalog={sampleCatalog}
        entries={[]}
        servers={sampleServers}
        groups={sampleGroups}
        onRefresh={vi.fn()}
        notify={vi.fn()}
      />
    );
    expect(screen.getByText(/trusted operator ipv4\/ipv6 addresses/i)).toBeInTheDocument();

    const scopeSelect = screen.getByLabelText(/^scope$/i);
    fireEvent.change(scopeSelect, { target: { value: "group" } });
    expect(screen.getByRole("option", { name: "edge-nodes" })).toBeInTheDocument();

    fireEvent.change(scopeSelect, { target: { value: "server" } });
    expect(screen.getByRole("option", { name: /web-01/i })).toBeInTheDocument();
  });

  it("renders Download nftables.conf link and curl + nft -c -f command box in PreviewPage", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        text: async () =>
          JSON.stringify({
            server_id: 1,
            server_name: "web-01",
            rendered_conf: "flush ruleset\ntable inet filter {}\n",
            diff_lines: [],
            revisions: [],
            has_unpublished_changes: false,
            published_revision: 1,
          }),
      })
    );

    render(
      <PreviewPage
        servers={sampleServers}
        selectedServerId={1}
        onSelectServer={vi.fn()}
        onRefresh={vi.fn()}
        notify={vi.fn()}
      />
    );

    const downloadLink = screen.getByRole("link", { name: /download nftables\.conf/i });
    expect(downloadLink).toHaveAttribute("href", "/api/v1/admin/servers/1/download");
    const commandBox = screen.getByText(/sudo nft -c -f \/tmp\/nftables\.conf\.new/i);
    expect(commandBox).toBeInTheDocument();
    expect(commandBox.textContent).toContain(
      "sudo cp -p /etc/nftables.conf /etc/nftables.conf.bak"
    );
    expect(commandBox.textContent).toContain(
      "sudo install -o root -g root -m 0755 /tmp/nftables.conf.new /etc/nftables.conf"
    );
    expect(commandBox.textContent).toContain("rm -f /tmp/nftables.conf.new");
    expect(commandBox.textContent).not.toContain(
      "mv /tmp/nftables.conf.new /etc/nftables.conf"
    );
  });

  it("shows default ports and feature flags in Register Server modal", () => {
    render(
      <DashboardPage
        servers={[]}
        onRefresh={vi.fn()}
        onNavigate={vi.fn()}
        notify={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: /register first server/i }));
    expect(screen.getByLabelText(/ssh port/i)).toHaveValue(22);
    expect(screen.getByLabelText(/ssh knock port/i)).toHaveValue(2222);
    expect(screen.getByLabelText(/snmp port/i)).toHaveValue(161);
    expect(screen.getByLabelText(/port knocking/i)).toBeChecked();
    expect(screen.getByLabelText(/trap auto-ban/i)).toBeChecked();
    expect(screen.getByLabelText(/public udp/i)).not.toBeChecked();
  });

  it("displays port/flag summary and submits PATCH via Edit Settings modal", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      text: async () =>
        JSON.stringify({
          server: {
            ...sampleServers[0],
            ssh_port: 2202,
            ssh_knock_port: 22220,
            snmp_port: 1161,
            enable_public_udp: true,
          },
        }),
    });
    vi.stubGlobal("fetch", fetchMock);
    const onRefresh = vi.fn().mockResolvedValue(undefined);
    const notify = vi.fn();

    render(
      <DashboardPage
        servers={sampleServers}
        groups={sampleGroups}
        onRefresh={onRefresh}
        onNavigate={vi.fn()}
        notify={notify}
      />
    );

    expect(screen.getByText("edge-nodes")).toBeInTheDocument();
    expect(screen.getByText(/ssh 22 · knock 2222 · snmp 161/i)).toBeInTheDocument();
    expect(screen.getByText("Knock: ON")).toBeInTheDocument();
    expect(screen.getByText("Trap-Ban: ON")).toBeInTheDocument();
    expect(screen.getByText("Public UDP: OFF")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /edit settings/i }));
    expect(screen.getByText(/\/etc\/ssh\/sshd_config/i)).toBeInTheDocument();
    expect(screen.getByText(/click/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/ssh port/i), { target: { value: "2202" } });
    fireEvent.change(screen.getByLabelText(/ssh knock port/i), { target: { value: "22220" } });
    fireEvent.change(screen.getByLabelText(/snmp port/i), { target: { value: "1161" } });
    fireEvent.click(screen.getByLabelText(/public udp/i));
    fireEvent.click(screen.getByRole("button", { name: /save settings/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/admin/servers/1",
        expect.objectContaining({
          method: "PATCH",
        })
      );
      expect(onRefresh).toHaveBeenCalled();
    });
  });

  it("manages Server Groups (create and delete with confirmation) in DashboardPage", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        text: async () =>
          JSON.stringify({
            group: {
              id: 8,
              name: "db-tier",
              description: "Database nodes",
              created_at: 1765800000,
            },
          }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({ deleted: true, id: 7 }),
      });
    vi.stubGlobal("fetch", fetchMock);
    const onRefresh = vi.fn().mockResolvedValue(undefined);

    render(
      <DashboardPage
        servers={sampleServers}
        groups={sampleGroups}
        onRefresh={onRefresh}
        onNavigate={vi.fn()}
        notify={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: /manage groups/i }));
    expect(screen.getByLabelText(/group name/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/group name/i), {
      target: { value: "db-tier" },
    });
    fireEvent.click(screen.getByRole("button", { name: /create group/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/admin/groups",
        expect.objectContaining({ method: "POST" })
      );
    });

    fireEvent.click(screen.getByRole("button", { name: /^delete$/i }));
    expect(screen.getByText(/delete group "edge-nodes"\?/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /delete group/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/admin/groups/7",
        expect.objectContaining({ method: "DELETE" })
      );
    });
  });

  it("clones a server and displays one-time pull credentials modal", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      text: async () =>
        JSON.stringify({
          server_id: 2,
          server_name: "web-02",
          hostname: "web-02.internal",
          server_token: "iw_cloned_token_123",
          pull_command: "curl -fsSL -H 'Authorization: Bearer iw_cloned_token_123' ...",
        }),
    });
    vi.stubGlobal("fetch", fetchMock);
    const onRefresh = vi.fn().mockResolvedValue(undefined);

    render(
      <DashboardPage
        servers={sampleServers}
        groups={sampleGroups}
        onRefresh={onRefresh}
        onNavigate={vi.fn()}
        notify={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: /^clone$/i }));
    expect(screen.getByText(/clone server — web-01/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/new server name/i), {
      target: { value: "web-02" },
    });
    fireEvent.change(screen.getByLabelText(/new hostname/i), {
      target: { value: "web-02.internal" },
    });
    fireEvent.click(screen.getByRole("button", { name: /clone node/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/admin/servers/1/clone",
        expect.objectContaining({ method: "POST" })
      );
      expect(screen.getByText(/server pull credentials — web-02/i)).toBeInTheDocument();
      expect(screen.getByText("iw_cloned_token_123")).toBeInTheDocument();
    });
  });

  it("renders AdminsPage with SSO Only/Password badges, anti-lockout self buttons, and Add/Reset/Delete flows", async () => {
    const usersList = [
      {
        id: 1,
        email: "admin@example.com",
        has_password: true,
        is_active: true,
        created_at: 1765800000,
      },
      {
        id: 2,
        email: "sso@example.com",
        has_password: false,
        is_active: true,
        created_at: 1765800010,
      },
    ];
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({ users: usersList }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () =>
          JSON.stringify({
            user: {
              id: 3,
              email: "new-sso@example.com",
              has_password: false,
              is_active: true,
              created_at: 1765800020,
            },
          }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({ users: usersList }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({ deleted: true, id: 2 }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({ users: [usersList[0]] }),
      });

    vi.stubGlobal("fetch", fetchMock);

    render(<AdminsPage currentUserEmail="admin@example.com" notify={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText("admin@example.com")).toBeInTheDocument();
      expect(screen.getByText("sso@example.com")).toBeInTheDocument();
    });

    expect(screen.getByText("SSO + Password")).toBeInTheDocument();
    expect(screen.getByText("SSO Only")).toBeInTheDocument();

    // Self Disable and Delete buttons are disabled
    const disableBtns = screen.getAllByRole("button", { name: /^disable$/i });
    const deleteBtns = screen.getAllByRole("button", { name: /^delete$/i });
    expect(disableBtns[0]).toBeDisabled();
    expect(deleteBtns[0]).toBeDisabled();
    expect(disableBtns[1]).not.toBeDisabled();
    expect(deleteBtns[1]).not.toBeDisabled();

    // Add Admin (SSO Only)
    fireEvent.click(screen.getByRole("button", { name: /add admin/i }));
    fireEvent.change(screen.getByLabelText(/admin email/i), {
      target: { value: "new-sso@example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: /create admin/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/admin/users",
        expect.objectContaining({ method: "POST" })
      );
    });

    // Delete second admin with confirmation
    fireEvent.click(screen.getAllByRole("button", { name: /^delete$/i })[1]);
    expect(screen.getByText(/delete admin "sso@example\.com"\?/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /delete admin/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/admin/users/2",
        expect.objectContaining({ method: "DELETE" })
      );
    });
  });

  it("shows Unpublished changes banner, Publish & Download, and Download Published Rev #N in PreviewPage", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        text: async () =>
          JSON.stringify({
            server_id: 1,
            server_name: "web-01",
            rendered_conf: "flush ruleset\ntable inet filter {}\n",
            diff_lines: ["+ 203.0.113.55"],
            revisions: [],
            has_unpublished_changes: true,
            published_revision: 1,
          }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () =>
          JSON.stringify({
            server_id: 1,
            revision: 2,
            config_sha256: "abc123",
          }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () =>
          JSON.stringify({
            server_id: 1,
            server_name: "web-01",
            rendered_conf: "flush ruleset\ntable inet filter {}\n",
            diff_lines: [],
            revisions: [],
            has_unpublished_changes: false,
            published_revision: 2,
          }),
      });
    vi.stubGlobal("fetch", fetchMock);
    const onRefresh = vi.fn().mockResolvedValue(undefined);

    render(
      <PreviewPage
        servers={sampleServers}
        selectedServerId={1}
        onSelectServer={vi.fn()}
        onRefresh={onRefresh}
        notify={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(screen.getByText("Unpublished changes")).toBeInTheDocument();
    });
    expect(
      screen.getByRole("link", { name: /download published rev #1/i })
    ).toHaveAttribute("href", "/api/v1/admin/servers/1/download");

    fireEvent.click(screen.getByRole("button", { name: /publish & download/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/admin/servers/1/publish",
        expect.objectContaining({ method: "POST" })
      );
      expect(onRefresh).toHaveBeenCalled();
    });
  });

  it("uses dynamic origin fallback in credentials modal when backend returns placeholder URL, and preserves backend origin when valid", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        text: async () =>
          JSON.stringify({
            server_id: 3,
            server_name: "db-01",
            hostname: "db-01.internal",
            server_token: "iw_reg_tok",
            pull_command:
              'curl -fsSL -H "Authorization: Bearer iw_reg_tok" \\\n  https://ironwall.example.internal/api/v1/pull/nftables.conf',
          }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () =>
          JSON.stringify({
            server_id: 1,
            server_name: "web-01",
            hostname: "web-01.internal",
            server_token: "iw_rot_tok",
            pull_command:
              'curl -fsSL -H "Authorization: Bearer iw_rot_tok" \\\n  https://fw.company.net/api/v1/pull/nftables.conf',
          }),
      });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <DashboardPage
        servers={sampleServers}
        groups={sampleGroups}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onNavigate={vi.fn()}
        notify={vi.fn()}
      />
    );

    // 1. Register Server with placeholder backend URL -> falls back to window.location.origin
    fireEvent.click(screen.getByRole("button", { name: /register server/i }));
    fireEvent.change(screen.getByLabelText(/server name/i), {
      target: { value: "db-01" },
    });
    fireEvent.change(screen.getByLabelText(/hostname/i), {
      target: { value: "db-01.internal" },
    });
    fireEvent.click(screen.getByRole("button", { name: /create node/i }));

    const expectedOrigin = window.location.origin;
    await waitFor(() => {
      expect(
        screen.getByText(new RegExp(`${expectedOrigin}/api/v1/pull/nftables\\.conf`))
      ).toBeInTheDocument();
    });
    expect(screen.queryByText(/ironwall\.example\.internal/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /copy command/i }));
    expect(writeText).toHaveBeenCalledWith(
      expect.stringContaining(`${expectedOrigin}/api/v1/pull/nftables.conf`)
    );
    fireEvent.click(screen.getByRole("button", { name: /^done$/i }));

    // 2. Rotate Token with real backend origin -> preserves https://fw.company.net
    fireEvent.click(screen.getByRole("button", { name: /^rotate$/i }));
    fireEvent.click(screen.getByRole("button", { name: /^rotate token$/i }));

    await waitFor(() => {
      expect(
        screen.getByText(/https:\/\/fw\.company\.net\/api\/v1\/pull\/nftables\.conf/)
      ).toBeInTheDocument();
    });
  });

  it("allows selecting and submitting permanent blocked IP/CIDR entries in SetsPage", async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce({
      ok: true,
      status: 201,
      text: async () =>
        JSON.stringify({
          entry: {
            id: 42,
            scope: "global",
            scope_id: null,
            set_name: "blocked",
            value: "198.51.100.0/24",
            action: "include",
            label: "Scanner subnet",
            created_at: 1765800000,
          },
        }),
    });
    vi.stubGlobal("fetch", fetchMock);
    const onRefresh = vi.fn().mockResolvedValue(undefined);
    const notify = vi.fn();

    render(
      <SetsPage
        catalog={sampleCatalog}
        entries={[]}
        servers={sampleServers}
        groups={sampleGroups}
        onRefresh={onRefresh}
        notify={notify}
      />
    );

    const setSelect = screen.getByLabelText(/set name/i);
    fireEvent.change(setSelect, { target: { value: "blocked" } });
    expect(
      screen.getByText(/permanent static ipv4\/ipv6 addresses or cidr ranges/i)
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/value/i), {
      target: { value: "198.51.100.0/24" },
    });
    fireEvent.change(screen.getByLabelText(/label/i), {
      target: { value: "Scanner subnet" },
    });
    fireEvent.click(screen.getByRole("button", { name: /add entry/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/admin/sets",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({
            scope: "global",
            scope_id: null,
            set_name: "blocked",
            value: "198.51.100.0/24",
            action: "include",
            label: "Scanner subnet",
          }),
        })
      );
    });
    expect(onRefresh).toHaveBeenCalled();
    expect(notify).toHaveBeenCalledWith("success", expect.stringContaining("blocked"));
  });
});
