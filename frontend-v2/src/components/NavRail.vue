<script setup>
import { ref, computed } from 'vue'
import { useMailStore } from '../stores/mail'
import PrismWordmark from './PrismWordmark.vue'
import {
  Plus, Search, X, Inbox, Star, Send, FileText, Trash2,
  ChevronRight, ShieldCheck, SlidersHorizontal, Globe,
  Check, MailPlus, RefreshCw, KeyRound,
  PenLine, Sun, Moon, Settings, Timer, History, Users, MoreHorizontal, Copy
} from 'lucide-vue-next'
import { remainingInfo, formatExpiry } from '../utils/tempMailbox.js'

const store = useMailStore()

const caps = computed(() => store.capabilities || {})

const identityInitial = computed(() => {
  const s = String(store.identityLabel || '').trim()
  return (s.charAt(0) || '·').toUpperCase()
})

const accountLinks = computed(() =>
  store.isAdmin
    ? [
        { href: '/account#members', label: '成员管理' },
        { href: '/account', label: '账户' }
      ]
    : [
        { href: '/account', label: '账户' },
        { href: '/account#history', label: '历史临时邮箱' }
      ]
)

const rowMenu = ref(null)

const openRowMenu = (event, mb) => {
  const rect = event.currentTarget?.getBoundingClientRect?.()
  const menuW = 164
  const menuH = 220
  const vw = window.innerWidth || 390
  const vh = window.innerHeight || 844
  const rawX = rect ? rect.right - menuW : 16
  const rawY = rect ? rect.bottom + 4 : 120
  rowMenu.value = {
    mb,
    x: Math.max(10, Math.min(rawX, vw - menuW - 10)),
    y: Math.max(10, rawY + menuH > vh ? (rect ? rect.top - menuH - 4 : vh - menuH - 10) : rawY)
  }
}

const closeRowMenu = () => {
  rowMenu.value = null
}

const runRowAction = async (fn) => {
  const mb = rowMenu.value?.mb
  rowMenu.value = null
  if (mb) await fn(mb)
}

const tempBadge = (mb) => (mb?.is_temp ? remainingInfo(mb.expires_at, store.nowTick) : null)

const tempTitle = (mb) => {
  if (!mb?.is_temp) return mb?.address
  const exp = formatExpiry(mb.expires_at)
  return exp ? `${mb.address}\n临时邮箱 · ${exp} 到期` : mb.address
}

const handleRenew = async (mb) => {
  try {
    await store.renewTempMailbox(mb.id)
  } catch {}
}

const domainForGroup = (grp) => (grp?.domain_id ? store.domains.find(d => d.id === grp.domain_id) : null)

/** What the per-group "+" does for this user, or null when nothing is allowed. */
const groupAddAction = (grp) => {
  if (!grp?.domain_id) return null
  if (grp.is_external) return caps.value.can_add_external ? 'external' : null
  if (caps.value.can_create_permanent_mailbox) return 'permanent'
  const dom = domainForGroup(grp)
  if (store.canCreateTemp && (dom?.can_create_temp || store.tempGrants.some(g => g.domain_id === grp.domain_id))) {
    return 'temp'
  }
  return null
}

const runGroupAdd = (grp) => {
  const action = groupAddAction(grp)
  if (action === 'external') store.openExternalModal()
  else if (action === 'permanent') openAddMailboxModal(grp.domain_id)
  else if (action === 'temp') store.openTempModal({ domain_id: grp.domain_id })
}

const sectionAddVisible = computed(() =>
  store.groupingMode === 'tags' ? true : Boolean(caps.value.can_manage_domains)
)

const collapsedGroups = ref(new Set())
const syncingMailboxIds = ref(new Set())

// Custom Micro-Modals
const showNewLabelModal = ref(false)
const newLabelName = ref('')
const assignNewLabelToEdit = ref(false)

const newMailboxDomain = ref(null)
const newMailboxPrefix = ref('')
const newMailboxNote = ref('')

const editingMailbox = ref(null)
const editForm = ref({ label_ids: [] })

// Drag & Drop State
const dragMode = ref(null) // 'group' | 'mailbox' | null
const draggingGroupId = ref(null)
const groupDropTargetId = ref(null)
const groupDropPosition = ref(null) // 'before' | 'after' | null
const dragOverGroupId = ref(null)
const draggingMailboxId = ref(null)
const draggingSourceGroupId = ref(null)
const mailboxDropTargetKey = ref(null)
const mailboxDropPosition = ref(null) // 'before' | 'after' | null
const pendingDropAction = ref(null)
let currentDragPayload = null

const isCollapsed = (groupId) => collapsedGroups.value.has(groupId)
const toggleGroupCollapse = (groupId) => {
  if (collapsedGroups.value.has(groupId)) {
    collapsedGroups.value.delete(groupId)
  } else {
    collapsedGroups.value.add(groupId)
  }
}

const displayGroups = computed(() => {
  if (store.groupedData && store.groupedData.groups) {
    return store.groupedData.groups
  }
  return store.domains.map(d => ({
    group_id: `domain_${d.id}`,
    name: `@${d.name}`,
    domain_id: d.id,
    is_external: d.is_external,
    color: '#3b82f6',
    unread_count: d.unread_count || 0,
    mailboxes: (d.mailboxes || []).map(m => ({ ...m, domain_name: d.name }))
  }))
})

const availableLabels = computed(() => {
  if (store.mailboxLabels && store.mailboxLabels.length > 0) {
    return store.mailboxLabels
  }
  if (store.groupedData?.groups) {
    return store.groupedData.groups
      .filter(g => g.label_id && g.label_id !== 0)
      .map(g => ({ id: g.label_id, name: g.name }))
  }
  return []
})

const formatMailboxLabel = (mb) => {
  if (mb.is_external) {
    const hasCustomName = mb.name && mb.name !== mb.prefix && mb.name !== mb.address
    return hasCustomName ? `${mb.address} · ${mb.name}` : mb.address
  }
  if (mb.is_temp) return mb.prefix
  return mb.name && mb.name !== mb.prefix ? `${mb.prefix} · ${mb.name}` : mb.prefix
}

const tempNote = (mb) => (mb?.is_temp && mb.name && mb.name !== mb.prefix && mb.name !== mb.address ? mb.name : '')

const handleSyncExternal = async (mb) => {
  if (syncingMailboxIds.value.has(mb.id)) return
  syncingMailboxIds.value.add(mb.id)
  try {
    const res = await store.syncExternalMailbox(mb.id)
    const syncStatus = String(res?.sync_status || '')
    if (res?.status === 'error' || syncStatus.startsWith('error')) {
      const reason = res?.detail || res?.error || syncStatus.replace(/^error:\s*/i, '') || '请检查授权码'
      store.notify(`同步异常: ${reason}`, 'error')
    } else {
      store.notify(`${mb.address} 同步完成`, 'success')
    }
  } catch (err) {
    store.notify(`同步失败: ${err.message}`, 'error')
  } finally {
    syncingMailboxIds.value.delete(mb.id)
  }
}

const isGroupSelected = (grp) => {
  if (store.selectedMailboxId || store.selectedSmartFilter) return false
  return Boolean(
    (store.groupingMode === 'tags' && grp.label_id !== undefined && store.selectedLabelId === grp.label_id) ||
    (grp.domain_id && store.selectedDomainId === grp.domain_id)
  )
}

const handleSelectGroup = (grp) => {
  if (store.groupingMode === 'tags') {
    store.selectScope({ labelId: grp.label_id })
  } else if (grp.domain_id) {
    store.selectScope({ domainId: grp.domain_id })
  } else {
    store.selectScope({ domainId: null, mailboxId: null })
  }
}

const handleSelectMailbox = (mb) => {
  store.selectScope({
    domainId: mb.domain_id || null,
    mailboxId: mb.id,
    labelId: store.selectedLabelId,
    smartFilter: store.selectedSmartFilter
  })
}

// --- Recipient-domain classification ("按域") ---
// Mutually exclusive with mailbox/group/tag scopes (see store.selectScope):
// picking a domain/address replaces the current scope, picking anything
// else clears the recipient filter. Re-clicking the active row clears it.
const expandedRecipientDomains = ref(new Set())

const isRecipientDomainExpanded = (domain) => expandedRecipientDomains.value.has(domain)

const toggleRecipientDomainExpand = (domain) => {
  if (expandedRecipientDomains.value.has(domain)) {
    expandedRecipientDomains.value.delete(domain)
  } else {
    expandedRecipientDomains.value.add(domain)
  }
}

const isRecipientDomainSelected = (domain) => store.selectedRecipientDomain === domain

const isRecipientAddressSelected = (address) => store.selectedRecipientAddress === address

const recipientDomainHasSelectedAddress = (node) =>
  Boolean(
    store.selectedRecipientAddress &&
      (node.recipients || []).some(r => r.address === store.selectedRecipientAddress)
  )

const handleSelectRecipientDomain = (node) => {
  expandedRecipientDomains.value.add(node.domain)
  if (isRecipientDomainSelected(node.domain)) {
    store.selectScope({})
  } else {
    store.selectScope({ recipientDomain: node.domain })
  }
}

const handleSelectRecipientAddress = (recipient) => {
  if (isRecipientAddressSelected(recipient.address)) {
    store.selectScope({})
  } else {
    store.selectScope({ recipientAddress: recipient.address })
  }
}

const handleSelectFolder = (folderId) => {
  store.isMobileNavOpen = false
  if (typeof window !== 'undefined' && window.innerWidth < 1024) {
    store.closeMail()
  }
  if (store.selectedFolder === folderId && folderId === 'inbox' && store.hasActiveScope) {
    store.selectScope({ domainId: null, mailboxId: null, labelId: null, smartFilter: null })
  } else {
    store.selectedFolder = folderId
    store.fetchMails()
  }
}

const openDomainDns = (domainId) => {
  const dom = store.domains.find(d => d.id === domainId)
  if (dom) {
    store.isMobileNavOpen = false
    store.activeDomainDns = dom
  }
}

const openAddMailboxModal = (domainId) => {
  const dom = store.domains.find(d => d.id === domainId)
  if (!dom) return
  newMailboxDomain.value = dom
  newMailboxPrefix.value = ''
  newMailboxNote.value = ''
}

const submitAddMailbox = async () => {
  const pfx = newMailboxPrefix.value.trim()
  if (!pfx || !newMailboxDomain.value) return
  const note = newMailboxNote.value.trim() || pfx
  try {
    await store.createMailbox(newMailboxDomain.value.id, pfx, note)
    newMailboxDomain.value = null
  } catch {}
}

const openNewLabelModal = (fromEditModal = false) => {
  assignNewLabelToEdit.value = fromEditModal
  newLabelName.value = ''
  showNewLabelModal.value = true
}

const submitCreateLabel = async () => {
  const name = newLabelName.value.trim()
  if (!name) return
  try {
    const created = await store.createMailboxLabel(name, '', '#71717a')
    if (assignNewLabelToEdit.value && created?.id && editingMailbox.value) {
      editForm.value.label_ids.push(created.id)
    }
    showNewLabelModal.value = false
  } catch {}
}

const handleDeleteLabel = async (grp) => {
  const ok = await store.askConfirm({
    title: '移除分组',
    message: `确定移除「${grp.name}」吗？组内邮箱不会被删除。`,
    confirmText: '移除',
    danger: true
  })
  if (ok) {
    try {
      await store.deleteMailboxLabel(grp.label_id)
    } catch {}
  }
}

const handleDeleteMailbox = async (mb) => {
  const ok = await store.askConfirm({
    title: '删除邮箱',
    message: `确定删除 ${mb.address} 吗？`,
    confirmText: '删除',
    danger: true
  })
  if (ok) {
    try {
      await store.deleteMailbox(mb.id)
    } catch {}
  }
}

let dragBlockedByControl = false

const markRowPointerTarget = (evt) => {
  dragBlockedByControl = Boolean(evt.target?.closest?.('button, a, input'))
}

const canDragDesktop = () => typeof window !== 'undefined' && window.innerWidth >= 1024

// Drag & Drop Handlers
const canReorderGroup = (grp) => {
  return canDragDesktop() && store.groupingMode === 'tags' && Boolean(grp.label_id && grp.label_id !== 0)
}

const resetDragState = () => {
  dragBlockedByControl = false
  dragMode.value = null
  draggingGroupId.value = null
  groupDropTargetId.value = null
  groupDropPosition.value = null
  dragOverGroupId.value = null
  draggingMailboxId.value = null
  draggingSourceGroupId.value = null
  mailboxDropTargetKey.value = null
  mailboxDropPosition.value = null
  currentDragPayload = null
}

const handleGroupDragStart = (evt, grp) => {
  if (dragBlockedByControl || !canReorderGroup(grp)) {
    dragBlockedByControl = false
    evt.preventDefault()
    return
  }
  dragMode.value = 'group'
  draggingGroupId.value = grp.group_id
  evt.dataTransfer.effectAllowed = 'move'
  evt.dataTransfer.setData('text/plain', JSON.stringify({
    type: 'group',
    groupId: grp.group_id,
    labelId: grp.label_id
  }))
}

const handleMailboxDragStart = (evt, mb, grp) => {
  if (dragBlockedByControl) {
    dragBlockedByControl = false
    evt.preventDefault()
    return
  }
  evt.stopPropagation()
  const sourceLabelId = grp.label_id !== undefined ? grp.label_id : null
  dragMode.value = 'mailbox'
  draggingMailboxId.value = mb.id
  draggingSourceGroupId.value = grp.group_id
  currentDragPayload = { mailbox: mb, sourceGroupId: grp.group_id, sourceLabelId }
  evt.dataTransfer.setData('text/plain', JSON.stringify({
    type: 'mailbox',
    mailboxId: mb.id,
    sourceGroupId: grp.group_id,
    sourceLabelId
  }))
  evt.dataTransfer.effectAllowed = 'copyMove'
}

const handleMailboxDragOver = (evt, mb, grp) => {
  if (dragMode.value !== 'mailbox') return
  if (draggingSourceGroupId.value === grp.group_id) {
    evt.preventDefault()
    evt.stopPropagation()
    dragOverGroupId.value = null
    if (mb.id === draggingMailboxId.value) {
      mailboxDropTargetKey.value = null
      mailboxDropPosition.value = null
      return
    }
    const rect = evt.currentTarget.getBoundingClientRect()
    mailboxDropTargetKey.value = `${grp.group_id}_${mb.id}`
    mailboxDropPosition.value = evt.clientY < (rect.top + rect.height / 2) ? 'before' : 'after'
    evt.dataTransfer.dropEffect = 'move'
  } else {
    mailboxDropTargetKey.value = null
    mailboxDropPosition.value = null
  }
}

const handleMailboxDragLeave = (evt, mb, grp) => {
  if (evt.currentTarget.contains(evt.relatedTarget)) return
  const key = `${grp.group_id}_${mb.id}`
  if (mailboxDropTargetKey.value === key) {
    mailboxDropTargetKey.value = null
    mailboxDropPosition.value = null
  }
}

const handleMailboxDrop = async (evt, targetMb, grp) => {
  if (dragMode.value !== 'mailbox' || draggingSourceGroupId.value !== grp.group_id) return
  evt.preventDefault()
  evt.stopPropagation()
  const sourceMbId = draggingMailboxId.value
  const pos = mailboxDropPosition.value || 'after'
  resetDragState()
  if (!sourceMbId || sourceMbId === targetMb.id) return

  const ids = (grp.mailboxes || []).map(m => m.id)
  const fromIdx = ids.indexOf(sourceMbId)
  if (fromIdx === -1) return
  ids.splice(fromIdx, 1)
  const toIdx = ids.indexOf(targetMb.id)
  if (toIdx === -1) return
  const insertIdx = pos === 'before' ? toIdx : toIdx + 1
  ids.splice(insertIdx, 0, sourceMbId)

  await store.reorderGroupMailboxes({
    groupId: grp.group_id,
    labelId: grp.label_id !== undefined ? grp.label_id : null,
    domainId: grp.domain_id ?? null,
    mailboxIds: ids
  })
}

const handleGroupDragOver = (evt, grp) => {
  evt.preventDefault()
  if (dragMode.value === 'group') {
    if (!canReorderGroup(grp) || grp.group_id === draggingGroupId.value) {
      groupDropTargetId.value = null
      groupDropPosition.value = null
      return
    }
    const rect = evt.currentTarget.getBoundingClientRect()
    const thresholdY = rect.top + Math.min(rect.height / 2, 18)
    groupDropTargetId.value = grp.group_id
    groupDropPosition.value = evt.clientY < thresholdY ? 'before' : 'after'
  } else if (dragMode.value === 'mailbox') {
    if (draggingSourceGroupId.value === grp.group_id) {
      dragOverGroupId.value = null
    } else if (store.groupingMode === 'tags' && grp.label_id !== undefined) {
      dragOverGroupId.value = grp.group_id
    }
  }
}

const handleGroupDragLeave = (evt, grp) => {
  if (evt.currentTarget.contains(evt.relatedTarget)) return
  if (dragMode.value === 'group' && groupDropTargetId.value === grp.group_id) {
    groupDropTargetId.value = null
    groupDropPosition.value = null
  } else if (dragMode.value === 'mailbox' && dragOverGroupId.value === grp.group_id) {
    dragOverGroupId.value = null
  }
}

const handleDrop = async (evt, grp) => {
  evt.preventDefault()

  if (dragMode.value === 'group') {
    const sourceId = draggingGroupId.value
    const pos = groupDropPosition.value || 'after'
    resetDragState()
    if (!sourceId || !canReorderGroup(grp) || sourceId === grp.group_id) return

    const reorderable = displayGroups.value.filter(g => g.label_id && g.label_id !== 0)
    const fromIdx = reorderable.findIndex(g => g.group_id === sourceId)
    if (fromIdx === -1) return
    const [moved] = reorderable.splice(fromIdx, 1)
    const targetIdx = reorderable.findIndex(g => g.group_id === grp.group_id)
    if (targetIdx === -1) return
    const insertIdx = pos === 'before' ? targetIdx : targetIdx + 1
    reorderable.splice(insertIdx, 0, moved)

    await store.reorderMailboxLabels(reorderable.map(g => g.label_id))
    return
  }

  dragOverGroupId.value = null
  if (!currentDragPayload) {
    try {
      const raw = evt.dataTransfer.getData('text/plain')
      if (raw) {
        const parsed = JSON.parse(raw)
        if (parsed.type === 'mailbox' || parsed.mailboxId) {
          const mb = store.allMailboxes.find(m => m.id === parsed.mailboxId)
          if (mb) {
            currentDragPayload = {
              mailbox: mb,
              sourceGroupId: parsed.sourceGroupId ?? null,
              sourceLabelId: parsed.sourceLabelId !== undefined ? parsed.sourceLabelId : null
            }
          }
        }
      }
    } catch {}
  }
  const payload = currentDragPayload
  resetDragState()
  if (!payload) return
  if (
    payload.sourceGroupId === grp.group_id ||
    (payload.sourceLabelId !== null && grp.label_id !== undefined && payload.sourceLabelId === grp.label_id)
  ) {
    const ids = (grp.mailboxes || []).map(m => m.id)
    const fromIdx = ids.indexOf(payload.mailbox.id)
    if (fromIdx > 0) {
      ids.splice(fromIdx, 1)
      ids.unshift(payload.mailbox.id)
      await store.reorderGroupMailboxes({
        groupId: grp.group_id,
        labelId: grp.label_id !== undefined ? grp.label_id : null,
        domainId: grp.domain_id ?? null,
        mailboxIds: ids
      })
    }
    return
  }
  if (store.groupingMode !== 'tags' || grp.label_id === undefined) return
  pendingDropAction.value = {
    mailbox: payload.mailbox,
    sourceLabelId: payload.sourceLabelId,
    targetGroup: grp
  }
}

const executeDropAction = async (mode) => {
  if (!pendingDropAction.value) return
  const { mailbox, sourceLabelId, targetGroup } = pendingDropAction.value
  let labelIds = [...(mailbox.labels ? mailbox.labels.map(l => l.id) : mailbox.label_ids || [])]
  if (mode === 'move') {
    if (sourceLabelId) {
      labelIds = labelIds.filter(id => id !== sourceLabelId)
    }
    if (targetGroup.label_id && targetGroup.label_id !== 0 && !labelIds.includes(targetGroup.label_id)) {
      labelIds.push(targetGroup.label_id)
    }
  } else if (mode === 'copy') {
    if (targetGroup.label_id && targetGroup.label_id !== 0 && !labelIds.includes(targetGroup.label_id)) {
      labelIds.push(targetGroup.label_id)
    }
  }
  try {
    await store.updateMailboxMetadata(mailbox.id, { label_ids: labelIds })
    store.notify(`已更新 ${mailbox.address} 归属分组`, 'success')
    pendingDropAction.value = null
  } catch {}
}

const openMailboxSettings = (mb) => {
  editingMailbox.value = mb
  const ids = mb.label_ids || (mb.labels ? mb.labels.map(l => l.id) : [])
  editForm.value = {
    label_ids: [...ids]
  }
}

const toggleEditLabel = (labelId) => {
  const idx = editForm.value.label_ids.indexOf(labelId)
  if (idx > -1) {
    editForm.value.label_ids.splice(idx, 1)
  } else {
    editForm.value.label_ids.push(labelId)
  }
}

const saveMailboxSettings = async () => {
  if (editingMailbox.value) {
    try {
      await store.updateMailboxMetadata(editingMailbox.value.id, {
        label_ids: editForm.value.label_ids
      })
      store.notify('设置已保存', 'success')
      editingMailbox.value = null
    } catch {}
  }
}
</script>

<template>
  <aside class="flex-shrink-0 flex flex-col select-none pt-3.5 pb-safe pl-3.5 pr-2.5">
    <!-- Brand & Quick Utility Icons -->
    <div class="flex items-center justify-between px-1.5 mb-3">
      <div class="flex items-center py-1">
        <PrismWordmark class="h-[13.5px] w-auto text-[var(--text-primary)]" />
      </div>

      <div class="flex items-center gap-0.5 text-[var(--text-muted)]">
        <button
          @click="store.toggleTheme()"
          class="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] transition"
          :title="store.theme === 'obsidian' ? '切换为浅色外观' : '切换为深色外观'"
        >
          <Sun v-if="store.theme === 'obsidian'" class="w-3.5 h-3.5" />
          <Moon v-else class="w-3.5 h-3.5" />
        </button>
        <button
          v-if="caps.can_add_external"
          @click="store.openExternalModal()"
          class="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] transition"
          title="添加外部邮箱"
        >
          <MailPlus class="w-3.5 h-3.5" />
        </button>
        <button
          v-if="caps.can_manage_domains"
          @click="store.isMobileNavOpen = false; store.isDomainModalOpen = true"
          class="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] transition"
          title="域名管理"
        >
          <Globe class="w-3.5 h-3.5" />
        </button>
        <button
          @click="store.isMobileNavOpen = false; store.isSettingsOpen = true"
          class="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] transition"
          title="设置 (⌘,)"
        >
          <Settings class="w-3.5 h-3.5" />
        </button>
        <button
          @click="store.isMobileNavOpen = false"
          class="lg:hidden p-1.5 rounded-lg hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] transition"
          aria-label="关闭菜单"
        >
          <X class="w-4 h-4" />
        </button>
      </div>
    </div>

    <!-- Primary Compose + Command Bar Trigger -->
    <div class="px-1 space-y-2 mb-3.5">
      <div v-if="store.canSend || store.canCreateTemp" class="flex items-stretch gap-1.5">
        <button
          v-if="store.canSend"
          @click="store.openCompose()"
          class="pm-btn-primary flex-1 min-w-0 h-8 px-3 rounded-lg text-[12px] font-medium flex items-center justify-between shadow-sm"
        >
          <span class="flex items-center gap-2 min-w-0">
            <PenLine class="w-3.5 h-3.5 stroke-[2] flex-shrink-0" />
            <span class="truncate">撰写新邮件</span>
          </span>
          <kbd class="hidden lg:inline text-[10px] font-mono opacity-60">C</kbd>
        </button>
        <button
          v-if="store.canCreateTemp"
          type="button"
          @click="store.openTempModal()"
          :class="[
            'h-8 rounded-lg text-[12px] font-medium flex items-center gap-1.5 transition flex-shrink-0',
            store.canSend
              ? 'px-2.5 bg-[var(--bg-input)] hover:bg-[var(--bg-hover)] border border-[var(--border-hairline)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              : 'pm-btn-primary flex-1 px-3 justify-between shadow-sm'
          ]"
          :title="!store.isAdmin && store.tempUsage.quota ? `新建临时邮箱 (T) · 已用 ${store.tempUsage.active_count}/${store.tempUsage.quota}` : '新建临时邮箱 (T)'"
        >
          <span class="flex items-center gap-1.5">
            <Plus class="w-3.5 h-3.5 stroke-[2]" />
            <span>临时邮箱</span>
          </span>
          <kbd v-if="!store.canSend" class="hidden lg:inline text-[10px] font-mono opacity-60">T</kbd>
        </button>
      </div>

      <button
        @click="store.isMobileNavOpen = false; store.isCommandOpen = true"
        class="w-full h-8 px-2.5 rounded-lg bg-[var(--bg-input)] hover:bg-[var(--bg-hover)] border border-[var(--border-hairline)] flex items-center justify-between text-[12px] text-[var(--text-muted)] transition"
      >
        <span class="flex items-center gap-2">
          <Search class="w-3.5 h-3.5" />
          <span>跳转邮箱或执行命令...</span>
        </span>
        <span class="hidden lg:inline pm-kbd">⌘K</span>
      </button>
    </div>

    <!-- Scrollable Navigation Tree -->
    <div class="flex-1 overflow-y-auto px-1 space-y-5">
      <!-- Core Folders -->
      <nav class="space-y-0.5">
        <button
          v-for="item in [
            { id: 'inbox', label: '收件箱', icon: Inbox, count: store.folderCounts.inbox, highlight: true },
            { id: 'starred', label: '星标', icon: Star, count: store.folderCounts.starred },
            { id: 'sent', label: '已发送', icon: Send, count: store.folderCounts.sent },
            { id: 'drafts', label: '草稿', icon: FileText, count: store.folderCounts.drafts },
            { id: 'trash', label: '废纸篓', icon: Trash2, count: store.folderCounts.trash }
          ]"
          :key="item.id"
          @click="handleSelectFolder(item.id)"
          :class="[
            'w-full h-7 px-2.5 rounded-lg text-[12.5px] flex items-center justify-between transition',
            store.selectedFolder === item.id && !store.hasActiveScope
              ? 'bg-[var(--bg-active)] text-[var(--text-primary)] font-medium'
              : store.selectedFolder === item.id
                ? 'bg-[var(--bg-subtle)] text-[var(--text-primary)] font-medium'
                : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
          ]"
        >
          <span class="flex items-center gap-2.5">
            <component
              :is="item.icon"
              :class="[
                'w-3.5 h-3.5 stroke-[1.75]',
                store.selectedFolder === item.id ? 'text-[var(--text-primary)]' : 'text-[var(--text-muted)]'
              ]"
            />
            <span>{{ item.label }}</span>
          </span>
          <span
            v-if="item.count"
            :class="[
              'text-[11px] font-mono tabular-nums',
              item.highlight && store.selectedFolder === item.id
                ? 'text-[var(--text-primary)] font-semibold'
                : 'text-[var(--text-muted)]'
            ]"
          >
            {{ item.count }}
          </span>
        </button>
      </nav>

      <!-- Borderless Tree Matrix: Groups / Domains -->
      <div class="space-y-1">
        <!-- Section Bar -->
        <div class="flex items-center justify-between px-2 pb-1">
          <div class="flex items-center gap-3 text-[11px] font-medium">
            <button
              @click="store.switchGroupingMode('tags')"
              :class="[
                'transition',
                store.groupingMode === 'tags'
                  ? 'text-[var(--text-primary)] font-semibold'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
              ]"
            >
              分组
            </button>
            <span class="text-[var(--border-strong)]">/</span>
            <button
              @click="store.switchGroupingMode('domain_first')"
              :class="[
                'transition',
                store.groupingMode === 'domain_first'
                  ? 'text-[var(--text-primary)] font-semibold'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
              ]"
            >
              域名
            </button>
          </div>

          <div class="flex items-center gap-0.5">
            <button
              v-if="caps.can_add_external"
              @click="store.openExternalModal()"
              class="px-1.5 py-0.5 rounded text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition"
              title="接入外部邮箱"
            >
              + 外部
            </button>
            <button
              v-if="sectionAddVisible"
              @click="store.groupingMode === 'tags' ? openNewLabelModal(false) : (store.isDomainModalOpen = true)"
              class="p-1 rounded text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition"
              :title="store.groupingMode === 'tags' ? '新建分组' : '添加域名'"
            >
              <Plus class="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <!-- Tree Nodes -->
        <div>
          <div
            v-for="grp in displayGroups"
            :key="grp.group_id"
            class="relative py-[1px]"
            @dragover.prevent="handleGroupDragOver($event, grp)"
            @dragleave="handleGroupDragLeave($event, grp)"
            @drop="handleDrop($event, grp)"
          >
            <!-- Drop Indicator (Before) -->
            <div
              v-if="dragMode === 'group' && groupDropTargetId === grp.group_id && groupDropPosition === 'before'"
              class="absolute -top-[1px] left-2 right-2 h-[1.5px] bg-[var(--accent-blue)] rounded-full z-20 pointer-events-none"
            />

            <!-- Group Row (Clean Tree Branch — No Heavy Borders) -->
            <div
              :draggable="canReorderGroup(grp)"
              @mousedown="markRowPointerTarget($event)"
              @dragstart="handleGroupDragStart($event, grp)"
              @dragend="resetDragState"
              @click="handleSelectGroup(grp)"
              :class="[
                'h-7 px-2 rounded-lg flex items-center justify-between cursor-pointer transition group/hdr',
                dragOverGroupId === grp.group_id
                  ? 'bg-[var(--bg-active)] ring-1 ring-[var(--border-focus)]'
                  : isGroupSelected(grp)
                    ? 'bg-[var(--bg-active)] text-[var(--text-primary)] font-medium'
                    : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]',
                draggingGroupId === grp.group_id ? 'opacity-40' : ''
              ]"
            >
              <div class="flex items-center gap-1.5 min-w-0">
                <button
                  @click.stop="toggleGroupCollapse(grp.group_id)"
                  class="p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)] transition flex-shrink-0"
                >
                  <ChevronRight
                    :class="[
                      'w-3.5 h-3.5 transition-transform duration-150',
                      !isCollapsed(grp.group_id) ? 'rotate-90' : ''
                    ]"
                  />
                </button>
                <span class="text-[12.5px] truncate">{{ grp.name }}</span>
                <span class="text-[10.5px] text-[var(--text-faint)] font-mono tabular-nums">
                  {{ grp.mailboxes?.length || 0 }}
                </span>
              </div>

              <div class="flex items-center gap-1 flex-shrink-0">
                <button
                  v-if="grp.domain_id && !grp.is_external && caps.can_manage_domains"
                  @click.stop="openDomainDns(grp.domain_id)"
                  class="pm-touch-show p-0.5 text-[var(--text-muted)] hover:text-[var(--accent-emerald)] opacity-0 group-hover/hdr:opacity-100 transition"
                  title="DNS 记录"
                >
                  <ShieldCheck class="w-3 h-3" />
                </button>
                <button
                  v-if="groupAddAction(grp)"
                  @click.stop="runGroupAdd(grp)"
                  class="pm-touch-show p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)] opacity-0 group-hover/hdr:opacity-100 transition"
                  :title="{ external: '接入外部邮箱', permanent: '新建邮箱', temp: '在此域名新建临时邮箱' }[groupAddAction(grp)]"
                >
                  <Timer v-if="groupAddAction(grp) === 'temp'" class="w-3 h-3" />
                  <Plus v-else class="w-3 h-3" />
                </button>
                <button
                  v-if="store.groupingMode === 'tags' && grp.label_id && grp.label_id !== 0"
                  @click.stop="handleDeleteLabel(grp)"
                  class="pm-touch-show p-0.5 text-[var(--text-muted)] hover:text-[var(--accent-rose)] opacity-0 group-hover/hdr:opacity-100 transition"
                  title="移除分组"
                >
                  <Trash2 class="w-3 h-3" />
                </button>
                <span
                  v-if="grp.unread_count"
                  class="text-[11px] font-mono tabular-nums text-[var(--text-secondary)] pl-0.5"
                >
                  {{ grp.unread_count }}
                </span>
              </div>
            </div>

            <!-- Nested Mailboxes along 1px Tree Guide Line -->
            <div
              v-if="grp.mailboxes && grp.mailboxes.length > 0 && !isCollapsed(grp.group_id)"
              class="ml-[15px] pl-2.5 border-l border-[var(--border-hairline)] my-0.5 space-y-[1px]"
            >
              <div
                v-for="mb in grp.mailboxes"
                :key="`${grp.group_id}_${mb.id}`"
                :draggable="canDragDesktop()"
                @mousedown="markRowPointerTarget($event)"
                @dragstart="handleMailboxDragStart($event, mb, grp)"
                @dragover="handleMailboxDragOver($event, mb, grp)"
                @dragleave="handleMailboxDragLeave($event, mb, grp)"
                @drop="handleMailboxDrop($event, mb, grp)"
                @dragend="resetDragState"
                @click.stop="handleSelectMailbox(mb)"
                :class="[
                  'pm-mb-row relative h-7 px-2 rounded-md flex items-center justify-between text-[12px] cursor-pointer transition group/mb',
                  store.selectedMailboxId === mb.id
                    ? 'bg-[var(--bg-active)] text-[var(--text-primary)] font-medium'
                    : 'text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]',
                  draggingMailboxId === mb.id && draggingSourceGroupId === grp.group_id ? 'opacity-40' : ''
                ]"
                :title="tempTitle(mb)"
              >
                <div
                  v-if="dragMode === 'mailbox' && mailboxDropTargetKey === `${grp.group_id}_${mb.id}` && mailboxDropPosition === 'before'"
                  class="absolute top-0 left-1 right-1 h-[1.5px] bg-[var(--accent-blue)] rounded-full z-20 pointer-events-none"
                />
                <div class="flex items-baseline gap-1.5 min-w-0 flex-1">
                  <span
                    v-if="tempNote(mb)"
                    :class="[
                      'text-[12px] truncate min-w-0 shrink',
                      mb.unread_count && store.selectedMailboxId !== mb.id ? 'text-[var(--text-primary)] font-medium' : ''
                    ]"
                  >
                    {{ tempNote(mb) }}
                  </span>
                  <span
                    :class="[
                      'font-mono text-[11.5px] truncate min-w-0',
                      tempNote(mb) ? 'pm-mb-prefix text-[10.5px] text-[var(--text-faint)] font-normal' : '',
                      !tempNote(mb) && mb.unread_count && store.selectedMailboxId !== mb.id ? 'text-[var(--text-primary)] font-medium' : ''
                    ]"
                  >
                    {{ formatMailboxLabel(mb) }}
                  </span>
                </div>

                <div class="flex items-center gap-1 flex-shrink-0 pl-1">
                  <span
                    v-if="mb.is_external && mb.sync_status && mb.sync_status.startsWith('error')"
                    class="text-[9.5px] font-mono px-1 rounded bg-[var(--accent-rose)]/15 text-[var(--accent-rose)]"
                    :title="mb.sync_status"
                  >
                    异常
                  </span>
                  <button
                    v-if="mb.is_external"
                    @click.stop="handleSyncExternal(mb)"
                    class="pm-touch-hide pm-mb-act p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)] opacity-0 group-hover/mb:opacity-100 transition"
                    title="同步"
                  >
                    <RefreshCw :class="['w-2.5 h-2.5', { 'animate-spin': syncingMailboxIds.has(mb.id) }]" />
                  </button>
                  <button
                    v-if="mb.is_external"
                    @click.stop="store.openExternalModal(mb)"
                    class="pm-touch-hide pm-mb-act p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)] opacity-0 group-hover/mb:opacity-100 transition"
                    title="凭据设置"
                  >
                    <KeyRound class="w-2.5 h-2.5" />
                  </button>
                  <button
                    @click.stop="openMailboxSettings(mb)"
                    class="pm-touch-hide pm-mb-act p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)] opacity-0 group-hover/mb:opacity-100 transition"
                    title="所属分组设置"
                  >
                    <SlidersHorizontal class="w-2.5 h-2.5" />
                  </button>
                  <button
                    v-if="store.canDeleteMailbox(mb) && !mb.is_default"
                    @click.stop="handleDeleteMailbox(mb)"
                    class="pm-touch-hide pm-mb-act p-0.5 text-[var(--text-muted)] hover:text-[var(--accent-rose)] opacity-0 group-hover/mb:opacity-100 transition"
                    title="删除"
                  >
                    <Trash2 class="w-2.5 h-2.5" />
                  </button>
                  <template v-if="tempBadge(mb)">
                    <span
                      :class="[
                        'pm-ttl-badge tabular-nums',
                        tempBadge(mb).urgent ? 'is-urgent' : '',
                        store.renewingMailboxId === mb.id ? 'hidden' : 'group-hover/mb:hidden'
                      ]"
                    >
                      {{ tempBadge(mb).text }}
                    </span>
                    <button
                      type="button"
                      @click.stop="handleRenew(mb)"
                      :class="[
                        'pm-ttl-badge is-action',
                        store.renewingMailboxId === mb.id ? 'inline-flex' : 'hidden group-hover/mb:inline-flex'
                      ]"
                      :title="`续期 ${Math.round((store.adminCap?.default_temp_ttl_hours || 168) / 24)} 天`"
                    >
                      <RefreshCw :class="['w-2.5 h-2.5', { 'animate-spin': store.renewingMailboxId === mb.id }]" />
                      <span>续期</span>
                    </button>
                  </template>
                  <span
                    v-if="mb.unread_count"
                    class="text-[10.5px] font-mono tabular-nums text-[var(--text-primary)] font-medium pl-1"
                  >
                    {{ mb.unread_count }}
                  </span>
                  <button
                    type="button"
                    @click.stop="openRowMenu($event, mb)"
                    class="pm-touch-only w-7 h-7 -mr-1 items-center justify-center rounded-md text-[var(--text-muted)] active:bg-[var(--bg-active)] transition"
                    title="更多操作"
                    aria-label="更多操作"
                  >
                    <MoreHorizontal class="w-3.5 h-3.5" />
                  </button>
                </div>
                <div
                  v-if="dragMode === 'mailbox' && mailboxDropTargetKey === `${grp.group_id}_${mb.id}` && mailboxDropPosition === 'after'"
                  class="absolute bottom-0 left-1 right-1 h-[1.5px] bg-[var(--accent-blue)] rounded-full z-20 pointer-events-none"
                />
              </div>
            </div>

            <!-- Drop Indicator (After) -->
            <div
              v-if="dragMode === 'group' && groupDropTargetId === grp.group_id && groupDropPosition === 'after'"
              class="absolute -bottom-[1px] left-2 right-2 h-[1.5px] bg-[var(--accent-blue)] rounded-full z-20 pointer-events-none"
            />
          </div>
        </div>
      </div>

      <!-- Recipient Domains: original To domain/address classification.
           Hidden entirely when the tree is empty or the API is unavailable. -->
      <div
        v-if="store.recipientDomains && store.recipientDomains.length > 0"
        class="space-y-1 pt-2 border-t border-[var(--border-hairline)]"
      >
        <div class="flex items-center justify-between px-2 pb-1">
          <div class="flex items-center gap-1.5 text-[11px] font-medium min-w-0">
            <span class="text-[var(--text-primary)] font-semibold">按域</span>
            <span class="text-[10.5px] text-[var(--text-faint)] font-mono tabular-nums">
              {{ store.recipientDomainsTotal }}
            </span>
          </div>
          <button
            v-if="store.hasRecipientFilter"
            @click="store.selectScope({})"
            class="px-1.5 py-0.5 rounded text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition flex-shrink-0"
            title="清除按域筛选，回到全部"
          >
            清除
          </button>
        </div>

        <div>
          <div
            v-for="node in store.recipientDomains"
            :key="node.domain"
            class="relative py-[1px]"
          >
            <!-- Domain Row -->
            <div
              @click="handleSelectRecipientDomain(node)"
              :class="[
                'h-7 px-2 rounded-lg flex items-center justify-between cursor-pointer transition',
                isRecipientDomainSelected(node.domain)
                  ? 'bg-[var(--bg-active)] text-[var(--text-primary)] font-medium'
                  : recipientDomainHasSelectedAddress(node)
                    ? 'bg-[var(--bg-subtle)] text-[var(--text-primary)] font-medium'
                    : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
              ]"
              :title="`@${node.domain} · 共 ${node.count} 封${node.unread_count ? ` · ${node.unread_count} 未读` : ''}`"
            >
              <div class="flex items-center gap-1.5 min-w-0">
                <button
                  @click.stop="toggleRecipientDomainExpand(node.domain)"
                  class="p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)] transition flex-shrink-0"
                  :aria-label="isRecipientDomainExpanded(node.domain) ? '收起收件人' : '展开收件人'"
                >
                  <ChevronRight
                    :class="[
                      'w-3.5 h-3.5 transition-transform duration-150',
                      isRecipientDomainExpanded(node.domain) ? 'rotate-90' : ''
                    ]"
                  />
                </button>
                <span class="text-[12.5px] truncate">@{{ node.domain }}</span>
                <span class="text-[10.5px] text-[var(--text-faint)] font-mono tabular-nums flex-shrink-0">
                  {{ node.count }}
                </span>
              </div>
              <span
                v-if="node.unread_count"
                class="text-[11px] font-mono tabular-nums text-[var(--text-secondary)] pl-1 flex-shrink-0"
              >
                {{ node.unread_count }}
              </span>
            </div>

            <!-- Recipient Addresses along 1px Tree Guide Line -->
            <div
              v-if="node.recipients && node.recipients.length > 0 && isRecipientDomainExpanded(node.domain)"
              class="ml-[15px] pl-2.5 border-l border-[var(--border-hairline)] my-0.5 space-y-[1px]"
            >
              <div
                v-for="recipient in node.recipients"
                :key="recipient.address"
                @click.stop="handleSelectRecipientAddress(recipient)"
                :class="[
                  'relative h-7 px-2 rounded-md flex items-center justify-between text-[12px] cursor-pointer transition',
                  isRecipientAddressSelected(recipient.address)
                    ? 'bg-[var(--bg-active)] text-[var(--text-primary)] font-medium'
                    : 'text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                ]"
                :title="`${recipient.address} · 共 ${recipient.count} 封${recipient.unread_count ? ` · ${recipient.unread_count} 未读` : ''}`"
              >
                <span
                  :class="[
                    'font-mono text-[11.5px] truncate min-w-0',
                    recipient.unread_count && !isRecipientAddressSelected(recipient.address)
                      ? 'text-[var(--text-primary)] font-medium'
                      : ''
                  ]"
                >
                  {{ recipient.address }}
                </span>
                <span class="flex items-center gap-1.5 flex-shrink-0 pl-1 font-mono tabular-nums">
                  <span class="text-[10.5px] text-[var(--text-faint)]">{{ recipient.count }}</span>
                  <span
                    v-if="recipient.unread_count"
                    class="text-[10.5px] text-[var(--text-primary)] font-medium"
                  >
                    {{ recipient.unread_count }}
                  </span>
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Mail Content Tags -->
      <div v-if="store.tags && store.tags.length > 0" class="space-y-0.5 pt-2 border-t border-[var(--border-hairline)]">
        <button
          v-for="t in store.tags"
          :key="t.id"
          @click="store.selectScope({ tag: store.selectedTag === t.name ? null : t.name })"
          :class="[
            'w-full h-7 px-2.5 rounded-lg text-[12px] flex items-center gap-2 transition',
            store.selectedTag === t.name
              ? 'bg-[var(--bg-active)] text-[var(--text-primary)] font-medium'
              : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]'
          ]"
        >
          <span class="font-mono text-[11px] text-[var(--text-muted)]">#</span>
          <span>{{ t.name }}</span>
        </button>
      </div>
    </div>

    <!-- Compact Single-Row Identity & Account Entry -->
    <div class="min-h-[40px] mt-1 py-1 px-0.5 border-t border-[var(--border-hairline)] flex items-center gap-1 flex-shrink-0">
      <a
        href="/account"
        class="flex-1 min-w-0 h-[30px] px-1.5 rounded-[8px] hover:bg-[var(--bg-hover)] flex items-center gap-2 transition"
        :title="`${store.identityLabel || '账户'}${store.authMe?.email ? ' · ' + store.authMe.email : ''}（前往账户）`"
      >
        <span class="pm-id-avatar" :class="{ 'is-admin': store.isAdmin }" aria-hidden="true">{{ identityInitial }}</span>
        <span class="text-[12px] font-medium text-[var(--text-primary)] truncate min-w-0">
          {{ store.identityLabel || '账户' }}
        </span>
        <span
          v-if="store.authMe"
          class="text-[10px] leading-none px-1.5 py-[2px] rounded bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-muted)] flex-shrink-0"
        >
          {{ store.isAdmin ? '管理员' : '成员' }}
        </span>
      </a>
      <a
        v-if="store.authMe"
        :href="store.isAdmin ? '/account#members' : '/account#history'"
        class="w-7 h-7 rounded-[7px] flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition flex-shrink-0"
        :title="store.isAdmin ? '成员管理' : '历史临时邮箱'"
        :aria-label="store.isAdmin ? '成员管理' : '历史临时邮箱'"
      >
        <Users v-if="store.isAdmin" class="w-3.5 h-3.5" />
        <History v-else class="w-3.5 h-3.5" />
      </a>
    </div>

    <Teleport to="body">
      <!-- Touch Mailbox Row Action Menu -->
      <div v-if="rowMenu" class="fixed inset-0 z-[65]" @click="closeRowMenu" @contextmenu.prevent="closeRowMenu">
        <div
          class="pm-modal fixed w-[164px] rounded-xl p-1 text-[12.5px] shadow-xl border border-[var(--border-hairline)]"
          :style="{ left: rowMenu.x + 'px', top: rowMenu.y + 'px' }"
          @click.stop
        >
          <button type="button" @click="runRowAction((m) => store.copyAddress(m.address))" class="w-full h-8 px-2.5 rounded-lg flex items-center gap-2 text-[var(--text-primary)] hover:bg-[var(--bg-hover)]">
            <Copy class="w-3.5 h-3.5 text-[var(--text-muted)]" /><span>复制地址</span>
          </button>
          <button v-if="rowMenu.mb.is_temp" type="button" @click="runRowAction(handleRenew)" class="w-full h-8 px-2.5 rounded-lg flex items-center gap-2 text-[var(--text-primary)] hover:bg-[var(--bg-hover)]">
            <RefreshCw class="w-3.5 h-3.5 text-[var(--text-muted)]" /><span>续期</span>
          </button>
          <button v-if="rowMenu.mb.is_external" type="button" @click="runRowAction(handleSyncExternal)" class="w-full h-8 px-2.5 rounded-lg flex items-center gap-2 text-[var(--text-primary)] hover:bg-[var(--bg-hover)]">
            <RefreshCw class="w-3.5 h-3.5 text-[var(--text-muted)]" /><span>立即同步</span>
          </button>
          <button v-if="rowMenu.mb.is_external" type="button" @click="runRowAction((m) => store.openExternalModal(m))" class="w-full h-8 px-2.5 rounded-lg flex items-center gap-2 text-[var(--text-primary)] hover:bg-[var(--bg-hover)]">
            <KeyRound class="w-3.5 h-3.5 text-[var(--text-muted)]" /><span>凭据设置</span>
          </button>
          <button type="button" @click="runRowAction(openMailboxSettings)" class="w-full h-8 px-2.5 rounded-lg flex items-center gap-2 text-[var(--text-primary)] hover:bg-[var(--bg-hover)]">
            <SlidersHorizontal class="w-3.5 h-3.5 text-[var(--text-muted)]" /><span>所属分组</span>
          </button>
          <template v-if="store.canDeleteMailbox(rowMenu.mb) && !rowMenu.mb.is_default">
            <div class="my-1 border-t border-[var(--border-hairline)]" />
            <button type="button" @click="runRowAction(handleDeleteMailbox)" class="w-full h-8 px-2.5 rounded-lg flex items-center gap-2 text-[var(--accent-rose)] hover:bg-[var(--bg-hover)]">
              <Trash2 class="w-3.5 h-3.5" /><span>删除邮箱</span>
            </button>
          </template>
        </div>
      </div>

      <!-- Micro Modal 1: Create Group -->
      <Transition name="fade-scale">
        <div
          v-if="showNewLabelModal"
          class="fixed inset-0 pm-backdrop z-[60] flex items-center justify-center p-4"
          @click.self="showNewLabelModal = false"
        >
        <div class="pm-modal rounded-2xl w-full max-w-xs p-4 space-y-3.5">
          <div class="flex items-center justify-between">
            <h3 class="text-[13px] font-semibold text-[var(--text-primary)]">新建分组</h3>
            <button @click="showNewLabelModal = false" class="text-[var(--text-muted)] hover:text-[var(--text-primary)]">
              <X class="w-4 h-4" />
            </button>
          </div>
          <input
            v-model="newLabelName"
            @keydown.enter.prevent="submitCreateLabel"
            type="text"
            placeholder="输入分组名称"
            autofocus
            class="w-full bg-[var(--bg-input)] border border-[var(--border-hairline)] focus:border-[var(--border-focus)] rounded-xl px-3 py-2 text-[12.5px] text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:outline-none transition"
          />
          <div class="flex items-center justify-end gap-2 pt-1">
            <button
              @click="showNewLabelModal = false"
              class="px-3 py-1.5 rounded-lg text-[12px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] transition"
            >
              取消
            </button>
            <button
              @click="submitCreateLabel"
              :disabled="!newLabelName.trim()"
              class="pm-btn-primary px-3.5 py-1.5 rounded-lg text-[12px] font-medium disabled:opacity-40"
            >
              创建
            </button>
          </div>
        </div>
      </div>
    </Transition>

      <!-- Micro Modal 2: Create Local Mailbox -->
      <Transition name="fade-scale">
        <div
          v-if="newMailboxDomain"
          class="fixed inset-0 pm-backdrop z-[60] flex items-center justify-center p-4"
          @click.self="newMailboxDomain = null"
        >
          <div class="pm-modal rounded-2xl w-full max-w-sm p-4 space-y-3.5">
            <div class="flex items-center justify-between">
              <h3 class="text-[13px] font-semibold text-[var(--text-primary)]">开通新邮箱</h3>
              <button @click="newMailboxDomain = null" class="text-[var(--text-muted)] hover:text-[var(--text-primary)]">
                <X class="w-4 h-4" />
              </button>
            </div>
            <div class="space-y-2.5">
              <div class="flex items-center bg-[var(--bg-input)] border border-[var(--border-hairline)] focus-within:border-[var(--border-focus)] rounded-xl overflow-hidden transition">
                <input
                  v-model="newMailboxPrefix"
                  @keydown.enter.prevent="submitAddMailbox"
                  type="text"
                  placeholder="前缀 (如 hello)"
                  autofocus
                  class="flex-1 min-w-0 bg-transparent px-3 py-2 text-[12.5px] font-mono text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:outline-none"
                />
              <span class="px-3 py-2 text-[12px] font-mono text-[var(--text-secondary)] border-l border-[var(--border-hairline)] bg-[var(--bg-subtle)]">
                @{{ newMailboxDomain.name }}
              </span>
            </div>
            <input
              v-model="newMailboxNote"
              @keydown.enter.prevent="submitAddMailbox"
              type="text"
              placeholder="备注名称 (选填)"
              class="w-full bg-[var(--bg-input)] border border-[var(--border-hairline)] focus:border-[var(--border-focus)] rounded-xl px-3 py-2 text-[12.5px] text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:outline-none transition"
            />
          </div>
          <div class="flex items-center justify-end gap-2 pt-1">
            <button
              @click="newMailboxDomain = null"
              class="px-3 py-1.5 rounded-lg text-[12px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] transition"
            >
              取消
            </button>
            <button
              @click="submitAddMailbox"
              :disabled="!newMailboxPrefix.trim()"
              class="pm-btn-primary px-3.5 py-1.5 rounded-lg text-[12px] font-medium disabled:opacity-40"
            >
              创建
            </button>
          </div>
        </div>
      </div>
    </Transition>

      <!-- Micro Modal 3: Drag & Drop Move/Copy -->
      <Transition name="fade-scale">
        <div
          v-if="pendingDropAction"
          class="fixed inset-0 pm-backdrop z-[60] flex items-center justify-center p-4"
          @click.self="pendingDropAction = null"
        >
        <div class="pm-modal rounded-2xl w-full max-w-xs p-4 space-y-4">
          <div class="flex items-center justify-between">
            <h3 class="text-[13px] font-semibold text-[var(--text-primary)]">归入分组</h3>
            <button @click="pendingDropAction = null" class="text-[var(--text-muted)] hover:text-[var(--text-primary)]">
              <X class="w-4 h-4" />
            </button>
          </div>
          <p class="text-[12.5px] text-[var(--text-secondary)] leading-relaxed">
            将 <span class="font-mono text-[var(--text-primary)] font-medium">{{ pendingDropAction.mailbox.address }}</span>
            归入 <span class="text-[var(--text-primary)] font-medium">「{{ pendingDropAction.targetGroup.name }}」</span>
          </p>
          <div class="flex items-center justify-end gap-2">
            <button
              @click="pendingDropAction = null"
              class="px-3 py-1.5 rounded-lg text-[12px] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition"
            >
              取消
            </button>
            <button
              @click="executeDropAction('move')"
              :class="[
                pendingDropAction.targetGroup.label_id === 0
                  ? 'pm-btn-primary px-3.5'
                  : 'px-3 bg-[var(--bg-hover)] hover:bg-[var(--bg-active)] text-[var(--text-primary)] border border-[var(--border-hairline)]',
                'py-1.5 rounded-lg text-[12px] font-medium transition'
              ]"
            >
              移动
            </button>
            <button
              v-if="pendingDropAction.targetGroup.label_id !== 0"
              @click="executeDropAction('copy')"
              class="pm-btn-primary px-3.5 py-1.5 rounded-lg text-[12px] font-medium"
            >
              多组共存
            </button>
          </div>
        </div>
      </div>
    </Transition>

      <!-- Micro Modal 4: Mailbox Group Settings -->
      <Transition name="fade-scale">
        <div
          v-if="editingMailbox"
          class="fixed inset-0 pm-backdrop z-[60] flex items-center justify-center p-4"
          @click.self="editingMailbox = null"
        >
        <div class="pm-modal rounded-2xl w-full max-w-sm p-4 space-y-4">
          <div class="flex items-center justify-between">
            <span class="font-mono text-[12.5px] font-semibold text-[var(--text-primary)] truncate">
              {{ editingMailbox.address }}
            </span>
            <button @click="editingMailbox = null" class="text-[var(--text-muted)] hover:text-[var(--text-primary)]">
              <X class="w-4 h-4" />
            </button>
          </div>

          <div>
            <div class="flex items-center justify-between mb-2">
              <span class="text-[11.5px] text-[var(--text-muted)]">所属分组</span>
              <button
                @click="openNewLabelModal(true)"
                class="text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] flex items-center gap-0.5 transition"
              >
                <Plus class="w-3 h-3" />
                <span>新建</span>
              </button>
            </div>
            <div class="flex flex-wrap gap-1.5">
              <button
                v-for="lbl in availableLabels"
                :key="lbl.id"
                type="button"
                @click="toggleEditLabel(lbl.id)"
                :class="[
                  'px-2.5 py-1 rounded-lg text-[12px] flex items-center gap-1.5 transition border',
                  editForm.label_ids.includes(lbl.id)
                    ? 'bg-[var(--bg-active)] border-[var(--border-focus)] text-[var(--text-primary)] font-medium'
                    : 'bg-[var(--bg-subtle)] border-[var(--border-hairline)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                ]"
              >
                <span>{{ lbl.name }}</span>
                <Check v-if="editForm.label_ids.includes(lbl.id)" class="w-3 h-3" />
              </button>
            </div>
          </div>

          <div class="flex items-center justify-end gap-2">
            <button
              @click="editingMailbox = null"
              class="px-3 py-1.5 rounded-lg text-[12px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] transition"
            >
              取消
            </button>
            <button
              @click="saveMailboxSettings"
              class="pm-btn-primary px-4 py-1.5 rounded-lg text-[12px] font-medium"
            >
              保存
            </button>
          </div>
        </div>
      </div>
    </Transition>
    </Teleport>
  </aside>
</template>
