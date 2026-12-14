import { IconCheck, IconPlus } from "@tabler/icons-react";
import { useState } from "react";
import { toast } from "sonner";
import { useCampaigns, useCampaignsForEntry, useAddCampaignEntry, useCreateCampaign } from "@/hooks/useCampaigns";
import styles from "./AddToCampaignPanel.module.css";

/** The reader's "Add to campaign" panel: every campaign, with a check on the ones this article is already in, and a row to create a new campaign and add the article to it in one step. Opened from the reader's More menu. */
export function AddToCampaignPanel({ entryId }: { entryId: string }) {
  const [newName, setNewName] = useState("");
  const { data: campaignsData, isLoading } = useCampaigns({ limit: 100 });
  const { data: entryCampaignIds } = useCampaignsForEntry(entryId);
  const addToCampaign = useAddCampaignEntry();
  const createCampaign = useCreateCampaign();

  const handleAdd = (campaignId: string, campaignName: string) => {
    addToCampaign.mutate(
      { campaignId, entryId },
      {
        onSuccess: () => toast.success(`Added to ${campaignName}`),
        onError: () => toast.error("Could not add to campaign"),
      },
    );
  };

  const handleCreateAndAdd = () => {
    const name = newName.trim();
    // Enter is not disabled like the button is, so a second press while the first create runs would make a duplicate.
    if (!name || createCampaign.isPending) return;
    createCampaign.mutate(
      { name },
      {
        onSuccess: (campaign) => {
          setNewName("");
          handleAdd(campaign.id, campaign.name);
        },
        onError: () => toast.error("Could not create the campaign"),
      },
    );
  };

  const campaigns = campaignsData?.items ?? [];

  return (
    <div className={styles.panel}>
      <div className={styles.createRow}>
        <input
          className={styles.createInput}
          placeholder="New campaign name"
          value={newName}
          onChange={(e) => setNewName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") handleCreateAndAdd();
          }}
          aria-label="New campaign name"
        />
        <button
          className={styles.createBtn}
          onClick={handleCreateAndAdd}
          disabled={!newName.trim() || createCampaign.isPending}
        >
          {createCampaign.isPending ? "Creating…" : "Create and add"}
        </button>
      </div>

      {isLoading ? (
        <p className={styles.empty}>Loading campaigns…</p>
      ) : campaigns.length === 0 ? (
        <p className={styles.empty}>No campaigns yet. Name one above to create it with this article in it.</p>
      ) : (
        <ul className={styles.list}>
          {campaigns.map((c) => {
            const added = !!entryCampaignIds?.includes(c.id);
            return (
              <li key={c.id}>
                <button
                  className={`${styles.option} ${added ? styles.optionAdded : ""}`}
                  onClick={() => handleAdd(c.id, c.name)}
                  disabled={added || addToCampaign.isPending}
                  title={added ? "This article is already in this campaign" : `Add this article to ${c.name}`}
                >
                  <span className={styles.check} aria-hidden="true">{added ? <IconCheck size={14} stroke={1.75} aria-hidden /> : <IconPlus size={14} stroke={2} aria-hidden />}</span>
                  <span className={styles.name}>{c.name}</span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
